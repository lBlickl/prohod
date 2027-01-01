package subscription

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// vlessFlowProblem mirrors the flow consistency rules of sing-box share links for a
// normalized outbound map: link paths (sb.flow) must not bypass them.
func vlessFlowProblem(normal map[string]any) string {
	flow := textOf(normal["flow"])
	if flow == "" {
		return ""
	}
	if flow != "xtls-rprx-vision" {
		return "flow " + flow + " is not supported"
	}
	if encryption := textOf(normal["encryption"]); encryption != "" && encryption != "none" {
		return ""
	}
	if transport, ok := normal["transport"].(map[string]any); ok {
		if kind := textOf(transport["type"]); kind != "" {
			return "flow " + flow + " is not supported over the " + kind + " transport"
		}
	}
	tlsOptions, ok := normal["tls"].(map[string]any)
	if !ok || tlsOptions["enabled"] != true {
		return "flow " + flow + " needs TLS or REALITY"
	}
	return ""
}

// convertExtendedOutbound converts TrustTunnel and Mieru sing-box JSON outbounds to their
// native link forms (tt:// TLV and mierus:// query) and decodes them back with the engine so
// the resulting Server carries the canonical outbound and a verified link.
func convertExtendedOutbound(content json.RawMessage, kind string, name string, codec Codec) Server {
	fields, err := decodeTree(content)
	if err != nil {
		return Server{Name: name, Reason: "the outbound cannot be read"}
	}
	delete(fields, "type")
	delete(fields, "tag")
	var notes []string
	if detour, ok := fields["detour"].(string); ok && detour != "" {
		notes = append(notes, "the provider's detour is not carried by a link; a rule's via row can set one")
	}
	delete(fields, "detour")
	normalized, err := codec.Normalize(kind, mustJSON(fields))
	if err != nil {
		return Server{Name: name, Reason: err.Error(), Notes: notes}
	}
	normal, err := decodeTree(normalized)
	if err != nil {
		return Server{Name: name, Reason: "the outbound options cannot be read", Notes: notes}
	}
	var link string
	switch kind {
	case "mieru":
		link, err = mieruSingBoxLink(normal, name)
	default:
		link, err = trustTunnelOutboundLink(normal, name)
	}
	if err != nil {
		return Server{Name: name, Reason: err.Error(), Notes: notes}
	}
	server := parseLink(link, 1, codec.Decode)
	server.Name = name
	server.Notes = append(notes, server.Notes...)
	return server
}

func extStringList(value any) []string {
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return strings.Split(v, ",")
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := textOf(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func mieruSingBoxLink(normal map[string]any, name string) (string, error) {
	host := textOf(normal["server"])
	user, password := textOf(normal["username"]), textOf(normal["password"])
	transport := strings.ToUpper(textOf(normal["transport"]))
	if transport == "" {
		transport = "TCP"
	}
	if host == "" || user == "" || password == "" || (transport != "TCP" && transport != "UDP") {
		return "", errors.New("a mieru server needs a host, username, password and TCP or UDP transport")
	}
	ports := extStringList(normal["server_ports"])
	if len(ports) == 0 {
		if p, ok := portOf(normal["server_port"]); ok {
			ports = []string{strconv.Itoa(int(p))}
		}
	}
	if len(ports) == 0 {
		return "", errors.New("a mieru server needs a port")
	}
	cleanPorts := make([]string, 0, len(ports))
	for _, port := range ports {
		if port = strings.TrimSpace(port); port != "" {
			cleanPorts = append(cleanPorts, port)
		}
	}
	if len(cleanPorts) == 0 {
		return "", errors.New("a mieru server needs a port")
	}
	ports = cleanPorts
	query := url.Values{}
	query.Set("profile", "prohod")
	for _, port := range ports {
		query.Add("port", port)
		query.Add("protocol", transport)
	}
	if mtu := textOf(normal["mtu"]); mtu != "" && mtu != "0" {
		query.Set("mtu", mtu)
	}
	if value := textOf(normal["multiplexing"]); value != "" {
		query.Set("multiplexing", value)
	}
	if value := textOf(normal["handshake_mode"]); value != "" {
		query.Set("handshake-mode", value)
	}
	if value := textOf(normal["traffic_pattern"]); value != "" {
		query.Set("traffic-pattern", value)
	}
	u := &url.URL{
		Scheme:   "mierus",
		User:     url.UserPassword(user, password),
		Host:     net.JoinHostPort(host, ports[0]),
		RawQuery: query.Encode(),
		Fragment: name,
	}
	return u.String(), nil
}

func extVarint(dst []byte, value uint64) []byte {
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

func extField(dst []byte, field uint64, value []byte) []byte {
	dst = extVarint(dst, field)
	dst = extVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func trustTunnelOutboundLink(normal map[string]any, name string) (string, error) {
	host := textOf(normal["server"])
	port, hasPort := portOf(normal["server_port"])
	user, password := textOf(normal["username"]), textOf(normal["password"])
	if host == "" || !hasPort || user == "" || password == "" {
		return "", errors.New("a trusttunnel server needs a host, port, username and password")
	}
	sni := host
	insecure := false
	if tlsOptions, ok := normal["tls"].(map[string]any); ok {
		if value := textOf(tlsOptions["server_name"]); value != "" {
			sni = value
		}
		if value, ok := tlsOptions["insecure"].(bool); ok {
			insecure = value
		}
	}
	protoCode := uint64(1)
	if quic, ok := normal["quic"].(bool); ok && quic {
		protoCode = 2
	}
	var payload []byte
	payload = extField(payload, 0, extVarint(nil, 2))
	payload = extField(payload, 1, []byte(sni))
	payload = extField(payload, 2, []byte(net.JoinHostPort(host, strconv.Itoa(int(port)))))
	payload = extField(payload, 5, []byte(user))
	payload = extField(payload, 6, []byte(password))
	if insecure {
		payload = extField(payload, 7, []byte{1})
	}
	payload = extField(payload, 9, extVarint(nil, protoCode))
	payload = extField(payload, 12, []byte(name))
	return "tt://?" + base64.RawURLEncoding.EncodeToString(payload) + "#" + url.PathEscape(name), nil
}
