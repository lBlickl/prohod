package model

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ServerLink is one share link and sing-box outbound JSON of a client of a VPN server.
// Links are a secret (they carry the client's password or UUID).
type ServerLink struct {
	ServerName   string `json:"server_name"`
	ServerLabel  string `json:"server_label"`
	ClientName   string `json:"client_name"`
	Protocol     string `json:"protocol"`
	Label        string `json:"label"`
	URL          string `json:"url"`
	OutboundJSON string `json:"outbound_json"`
	Disabled     bool   `json:"disabled,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ServerLinks builds share links and sing-box outbound JSON objects for every client of
// every server (disabled servers and clients carry Disabled: true). publicOverrides, when
// non-nil, overrides public_address by server section name for this call only. It never
// emits 0.0.0.0 or :: as the server address: a missing address is reported in Error.
func ServerLinks(config *Config, publicOverrides map[string]string) []ServerLink {
	result := make([]ServerLink, 0)
	if config == nil {
		return result
	}
	for si := range config.Servers {
		srv := &config.Servers[si]
		serverLabel := srv.Label
		if serverLabel == "" {
			serverLabel = srv.Name
		}
		host := srv.PublicAddress
		if override := strings.TrimSpace(publicOverrides[srv.Name]); override != "" {
			host = cleanPublicAddress(override)
		}
		clients := make([]ServerClient, 0, len(srv.Clients))
		if srv.AllowAnonymous {
			clients = append(clients, ServerClient{Name: "", Username: "", Enabled: true})
		} else {
			clients = append(clients, srv.Clients...)
		}
		for ci := range clients {
			cl := &clients[ci]
			label := serverLabel
			if cl.Name != "" && cl.Name != serverLabel {
				label += " · " + cl.Name
			}
			item := ServerLink{
				ServerName:  srv.Name,
				ServerLabel: serverLabel,
				ClientName:  cl.Name,
				Protocol:    srv.Protocol,
				Label:       label,
				Disabled:    !srv.Enabled || (!cl.Enabled && !srv.AllowAnonymous),
			}
			port := srv.PortNumber()
			if port == 0 {
				item.Error = "listen_port is not set: save a valid port first"
				result = append(result, item)
				continue
			}
			if host == "" {
				item.Error = "public_address is not set: enter the external domain or IP address clients connect to"
				result = append(result, item)
				continue
			}
			if !ValidPublicAddress(host) {
				item.Error = "public_address must be an external domain name or IP address (not 0.0.0.0 or ::)"
				result = append(result, item)
				continue
			}

			outbound, err := serverOutboundMap(srv, cl, host, port)
			if err != nil {
				item.Error = err.Error()
				result = append(result, item)
				continue
			}
			if raw, err := json.MarshalIndent(outbound, "", "  "); err == nil {
				item.OutboundJSON = string(raw)
			}
			link, err := serverShareURL(srv, cl, host, port, label)
			if err != nil {
				item.Error = err.Error()
			} else {
				item.URL = link
			}
			result = append(result, item)
		}
	}
	return result
}

func serverUsesSelfSigned(srv *Server) bool {
	return srv.Security == ServerSecurityTLS && !srv.CustomCertificate()
}

func serverTLSServerName(srv *Server) string {
	if srv.Security == ServerSecurityReality && srv.RealityHandshakeServer != "" {
		return srv.RealityHandshakeServer
	}
	return srv.ServerName()
}

func serverRealityPublic(srv *Server) (string, error) {
	if srv.RealityPublicKey != "" {
		return srv.RealityPublicKey, nil
	}
	if srv.RealityPrivateKey != "" {
		return RealityPublicFromPrivate(srv.RealityPrivateKey)
	}
	return "", fmt.Errorf("REALITY keys are not generated yet: Save & Apply first")
}

func serverClientEncryption(srv *Server) (string, error) {
	if srv.VLESSEncryption == "" || srv.VLESSEncryption == "none" {
		return "", nil
	}
	if pub := srv.VLESSEncryptionPublicKey; pub != "" {
		return VLESSClientEncryptionFor(srv.VLESSEncryption, mustB64(pub)), nil
	}
	priv, ok := VLESSDecryptionPrivateKey(srv.VLESSDecryption)
	if !ok {
		return "", fmt.Errorf("VLESS Encryption keys are not generated yet: Save & Apply first")
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return "", err
	}
	return VLESSClientEncryptionFor(srv.VLESSEncryption, key.PublicKey().Bytes()), nil
}

func mustB64(text string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(text)
	return b
}

func serverOutboundTLS(srv *Server) (map[string]any, error) {
	if !srv.UsesTLS() {
		return nil, nil
	}
	tlsMap := map[string]any{"enabled": true, "server_name": serverTLSServerName(srv)}
	switch srv.Security {
	case ServerSecurityTLS:
		if serverUsesSelfSigned(srv) {
			tlsMap["insecure"] = true
		}
	case ServerSecurityReality:
		pub, err := serverRealityPublic(srv)
		if err != nil {
			return nil, err
		}
		reality := map[string]any{"enabled": true, "public_key": pub}
		if srv.RealityShortID != "" {
			reality["short_id"] = srv.RealityShortID
		}
		tlsMap["reality"] = reality
		tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	}
	if srv.Protocol == "tuic" {
		tlsMap["alpn"] = []string{"h3"}
	}
	return tlsMap, nil
}

func serverOutboundTag(srv *Server, cl *ServerClient) string {
	name := serverUsername(cl.Username, cl.SectionName)
	return ServerInboundTag(srv.Name) + "-" + name
}

func serverOutboundMap(srv *Server, cl *ServerClient, host string, port uint16) (map[string]any, error) {
	out := map[string]any{
		"type":        srv.Protocol,
		"tag":         serverOutboundTag(srv, cl),
		"server":      host,
		"server_port": int(port),
	}
	tlsMap, err := serverOutboundTLS(srv)
	if err != nil {
		return nil, err
	}
	if tlsMap != nil {
		out["tls"] = tlsMap
	}
	switch srv.Protocol {
	case "vless":
		out["uuid"] = cl.UUID
		if flow := srv.ClientFlow(cl); flow != "" {
			out["flow"] = flow
		}
		enc, err := serverClientEncryption(srv)
		if err != nil {
			return nil, err
		}
		if enc != "" {
			out["encryption"] = enc
		}
	case "trojan", "hysteria2", "anytls":
		out["password"] = cl.Password
	case "shadowsocks":
		out["method"] = srv.Method
		out["password"] = cl.Password
	case "tuic":
		out["uuid"] = cl.UUID
		out["password"] = cl.Password
		out["congestion_control"] = "cubic"
	case "vmess":
		out["uuid"] = cl.UUID
		out["security"] = "auto"
	case "trusttunnel":
		out["username"] = cl.Username
		out["password"] = cl.Password
		if srv.Network == ServerNetworkUDP {
			out["quic"] = true
		}
	case "mieru":
		out["username"] = cl.Username
		out["password"] = cl.Password
		out["transport"] = srv.Transport
		if mtu, err := strconv.ParseUint(srv.MTU, 10, 32); err == nil && mtu > 0 {
			out["mtu"] = uint32(mtu)
		}
		if srv.TrafficPattern != "" {
			out["traffic_pattern"] = srv.TrafficPattern
		}
	case "mixed", "socks":
		out["type"] = "socks"
		if !srv.AllowAnonymous {
			out["username"] = cl.Username
			out["password"] = cl.Password
		}
	case "http":
		out["type"] = "http"
		if !srv.AllowAnonymous {
			out["username"] = cl.Username
			out["password"] = cl.Password
		}
	}
	return out, nil
}

func serverBaseURL(scheme string, host string, port uint16) *url.URL {
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(int(port)))}
}

func addTLSQuery(srv *Server, q url.Values) error {
	security := srv.Security
	q.Set("security", security)
	switch security {
	case ServerSecurityTLS:
		q.Set("sni", serverTLSServerName(srv))
		if serverUsesSelfSigned(srv) {
			q.Set("insecure", "1")
		}
	case ServerSecurityReality:
		pub, err := serverRealityPublic(srv)
		if err != nil {
			return err
		}
		q.Set("sni", serverTLSServerName(srv))
		q.Set("pbk", pub)
		if srv.RealityShortID != "" {
			q.Set("sid", srv.RealityShortID)
		}
		q.Set("fp", "chrome")
	}
	return nil
}

func serverShareURL(srv *Server, cl *ServerClient, host string, port uint16, label string) (string, error) {
	switch srv.Protocol {
	case "vless":
		if cl.UUID == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("vless", host, port)
		u.User = url.User(cl.UUID)
		q := url.Values{"type": {"tcp"}}
		if err := addTLSQuery(srv, q); err != nil {
			return "", err
		}
		if flow := srv.ClientFlow(cl); flow != "" {
			q.Set("flow", flow)
		}
		enc, err := serverClientEncryption(srv)
		if err != nil {
			return "", err
		}
		if enc != "" {
			q.Set("encryption", enc)
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "trojan":
		if cl.Password == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("trojan", host, port)
		u.User = url.User(cl.Password)
		q := url.Values{}
		if err := addTLSQuery(srv, q); err != nil {
			return "", err
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "shadowsocks":
		if cl.Password == "" {
			return "", errNoClientCredentials
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(srv.Method + ":" + cl.Password))
		return "ss://" + userinfo + "@" + net.JoinHostPort(host, strconv.Itoa(int(port))) + "#" + url.PathEscape(label), nil
	case "hysteria2":
		if cl.Password == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("hysteria2", host, port)
		u.User = url.User(cl.Password)
		q := url.Values{"sni": {serverTLSServerName(srv)}}
		if serverUsesSelfSigned(srv) {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "tuic":
		if cl.UUID == "" || cl.Password == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("tuic", host, port)
		u.User = url.UserPassword(cl.UUID, cl.Password)
		q := url.Values{
			"congestion_control": {"cubic"},
			"sni":                {serverTLSServerName(srv)},
			"alpn":               {"h3"},
		}
		if serverUsesSelfSigned(srv) {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "vmess":
		if cl.UUID == "" {
			return "", errNoClientCredentials
		}
		vmessMap := map[string]string{
			"v": "2", "ps": label, "add": host, "port": strconv.Itoa(int(port)),
			"id": cl.UUID, "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "tls": "",
		}
		if srv.Security == ServerSecurityTLS {
			vmessMap["tls"] = "tls"
			vmessMap["sni"] = serverTLSServerName(srv)
			if serverUsesSelfSigned(srv) {
				vmessMap["allowInsecure"] = "1"
			}
		}
		raw, err := json.Marshal(vmessMap)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(raw), nil
	case "anytls":
		if cl.Password == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("anytls", host, port)
		u.User = url.User(cl.Password)
		q := url.Values{"sni": {serverTLSServerName(srv)}}
		if serverUsesSelfSigned(srv) {
			q.Set("insecure", "1")
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "trusttunnel":
		if cl.Username == "" || cl.Password == "" {
			return "", errNoClientCredentials
		}
		return trustTunnelShareLink(srv, cl, host, port, label), nil
	case "mieru":
		if cl.Username == "" || cl.Password == "" {
			return "", errNoClientCredentials
		}
		u := serverBaseURL("mierus", host, port)
		u.User = url.UserPassword(cl.Username, cl.Password)
		q := url.Values{
			"profile":  {srv.Name},
			"port":     {strconv.Itoa(int(port))},
			"protocol": {srv.Transport},
		}
		if srv.MTU != "" {
			q.Set("mtu", srv.MTU)
		}
		u.RawQuery = q.Encode()
		u.Fragment = label
		return u.String(), nil
	case "mixed", "socks", "http":
		scheme := "socks5"
		if srv.Protocol == "http" {
			scheme = "http"
		}
		u := serverBaseURL(scheme, host, port)
		if !srv.AllowAnonymous {
			u.User = url.UserPassword(cl.Username, cl.Password)
		}
		u.Fragment = label
		return u.String(), nil
	}
	return "", fmt.Errorf("share links are not supported for protocol %s", srv.Protocol)
}

var errNoClientCredentials = fmt.Errorf("client credentials are not generated yet: Save & Apply first")

// tt:// TLV field numbers, from common/sharelink/trusttunnel.go of the engine.
const (
	ttFieldVersion       uint64 = 0
	ttFieldHostname      uint64 = 1
	ttFieldAddress       uint64 = 2
	ttFieldCustomSNI     uint64 = 3
	ttFieldUsername      uint64 = 5
	ttFieldPassword      uint64 = 6
	ttFieldSkipVerify    uint64 = 7
	ttFieldUpstreamProto uint64 = 9
	ttFieldName          uint64 = 12
)

// ttWriteVarint writes a QUIC variable-length integer (RFC 9000 §16).
func ttWriteVarint(dst []byte, value uint64) []byte {
	switch {
	case value < (1 << 6):
		return append(dst, byte(value))
	case value < (1 << 14):
		return append(dst, byte(value>>8)|0x40, byte(value))
	case value < (1 << 30):
		return append(dst, byte(value>>24)|0x80, byte(value>>16), byte(value>>8), byte(value))
	default:
		return append(dst, byte(value>>56)|0xc0, byte(value>>48), byte(value>>40), byte(value>>32),
			byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

func ttWriteField(dst []byte, field uint64, value []byte) []byte {
	dst = ttWriteVarint(dst, field)
	dst = ttWriteVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func trustTunnelShareLink(srv *Server, cl *ServerClient, host string, port uint16, label string) string {
	var payload []byte
	var versionBuf [8]byte
	versionRaw := ttWriteVarint(versionBuf[:0], 2)
	payload = ttWriteField(payload, ttFieldVersion, versionRaw)
	payload = ttWriteField(payload, ttFieldHostname, []byte(serverTLSServerName(srv)))
	payload = ttWriteField(payload, ttFieldAddress, []byte(net.JoinHostPort(host, strconv.Itoa(int(port)))))
	sni := serverTLSServerName(srv)
	if sni != host {
		payload = ttWriteField(payload, ttFieldCustomSNI, []byte(sni))
	}
	payload = ttWriteField(payload, ttFieldUsername, []byte(cl.Username))
	payload = ttWriteField(payload, ttFieldPassword, []byte(cl.Password))
	if serverUsesSelfSigned(srv) {
		payload = ttWriteField(payload, ttFieldSkipVerify, []byte{1})
	}
	protoCode := uint64(1) // HTTP/2
	if srv.Network == ServerNetworkUDP {
		protoCode = 2 // HTTP/3
	}
	var protoBuf [8]byte
	protoRaw := ttWriteVarint(protoBuf[:0], protoCode)
	payload = ttWriteField(payload, ttFieldUpstreamProto, protoRaw)
	payload = ttWriteField(payload, ttFieldName, []byte(label))

	return "tt://?" + base64.RawURLEncoding.EncodeToString(payload) + "#" + url.PathEscape(label)
}
