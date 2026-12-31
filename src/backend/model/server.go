package model

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/uci"
)

// DefaultServerCertDir is where self-signed certificates of VPN servers are kept, one
// directory per server UCI section.
const DefaultServerCertDir = "/etc/prohod/certs"

// ServerProtocols are the VPN server protocols the planner can build inbounds for.
var ServerProtocols = []string{
	"vless", "trojan", "shadowsocks", "hysteria2", "tuic", "vmess",
	"anytls", "mixed", "http", "socks", "trusttunnel", "mieru",
}

// ServerMethods are the Shadowsocks methods with multi-user support and keys of any
// length, so every client can have a generated password of its own.
var ServerMethods = []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}

// VLESSEncryptionModes are the modes of VLESS Encryption besides "none".
var VLESSEncryptionModes = []string{"native", "xorpub", "random"}

// ServerTagPrefix and the UCI section name make a server's inbound tag.
const ServerTagPrefix = "prohod-srv-"

const (
	ServerRoutingRules   = "rules"
	ServerRoutingDirect  = "direct"
	ServerRoutingSection = "section"

	ServerSecurityNone    = "none"
	ServerSecurityTLS     = "tls"
	ServerSecurityReality = "reality"

	ServerNetworkTCP  = "tcp"
	ServerNetworkUDP  = "udp"
	ServerNetworkBoth = "tcp_udp"
)

var (
	serverSectionNameRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	serverIfnameRE      = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)
	serverUsernameRE    = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)
	serverUUIDRE        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	serverHexIDRE       = regexp.MustCompile(`^([0-9a-fA-F]{2}){1,8}$`)
	serverHostLabelRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Server is one "config server" block: an inbound of the engine listening for clients.
type Server struct {
	// Name is the UCI section name ([A-Za-z0-9_]{1,64}); Label is only for people.
	Name  string
	Label string
	// Enabled defaults to false: a new row is never exposed before the user turns it on.
	Enabled  bool
	Protocol string
	Listen   string
	// ListenPort is kept as written, like Section.MixedProxyPort; PortNumber() reads it.
	ListenPort       string
	OpenFirewall     bool
	ListenInterfaces []string
	PublicAddress    string

	Security           string
	TLSServerName      string
	TLSCertificatePath string
	TLSKeyPath         string

	RealityHandshakeServer string
	RealityHandshakePort   string
	RealityPrivateKey      string
	RealityPublicKey       string
	RealityShortID         string

	Flow                     string
	VLESSEncryption          string
	VLESSDecryption          string
	VLESSEncryptionPublicKey string

	Method         string
	Network        string // trusttunnel: tcp, udp, tcp_udp
	Transport      string // mieru: TCP or UDP
	MTU            string // mieru, optional
	TrafficPattern string // mieru, optional base64

	AllowAnonymous bool
	RoutingMode    string
	RoutingSection string

	// CertDir is the directory holding <server>/<cert,key>; DefaultServerCertDir in Load.
	// A test points it at a temporary directory.
	CertDir string
	Clients []ServerClient
}

// ServerClient is one "config server_client" block belonging to a server.
type ServerClient struct {
	// SectionName is the UCI section name of the row; Name is the name option (default
	// SectionName), Username the account name written into the inbound's users.
	SectionName    string
	Server         string
	Name           string
	Username       string
	Enabled        bool
	UUID           string
	Password       string
	Flow           string
	RoutingMode    string
	RoutingSection string
}

// ServerInboundTag is the tag of a server's inbound; the section name is sanitized to
// [A-Za-z0-9_] (Load already requires the section name to be of that form).
func ServerInboundTag(sectionName string) string {
	var b strings.Builder
	for _, r := range sectionName {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return ServerTagPrefix + b.String()
}

// DefaultServerSecurity is the security used when the option is empty.
func DefaultServerSecurity(protocol string) string {
	switch protocol {
	case "vless":
		return ServerSecurityReality
	case "trojan", "hysteria2", "tuic", "anytls", "trusttunnel":
		return ServerSecurityTLS
	default:
		return ServerSecurityNone
	}
}

// DefaultServerMethod is the Shadowsocks method when the option is empty.
func DefaultServerMethod() string { return "aes-128-gcm" }

// PortNumber is the validated port of a loaded server (0 when none).
func (s *Server) PortNumber() uint16 {
	p, _ := serverPort(s.ListenPort)
	return uint16(p)
}

func serverPort(text string) (int, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false
	}
	n, err := strconv.Atoi(text)
	return n, err == nil
}

// UsesTLS tells whether the server has a TLS configuration.
func (s *Server) UsesTLS() bool {
	return s.Security == ServerSecurityTLS || s.Security == ServerSecurityReality
}

// CustomCertificate tells that the user gave certificate and key paths instead of the
// generated self-signed pair.
func (s *Server) CustomCertificate() bool {
	return s.TLSCertificatePath != "" && s.TLSKeyPath != ""
}

// CertificatePath is the certificate file the inbound points at.
func (s *Server) CertificatePath() string {
	if s.CustomCertificate() {
		return s.TLSCertificatePath
	}
	dir := s.CertDir
	if dir == "" {
		dir = DefaultServerCertDir
	}
	return path.Join(dir, s.Name, "cert.pem")
}

// KeyPath is the private key file the inbound points at.
func (s *Server) KeyPath() string {
	if s.CustomCertificate() {
		return s.TLSKeyPath
	}
	dir := s.CertDir
	if dir == "" {
		dir = DefaultServerCertDir
	}
	return path.Join(dir, s.Name, "key.pem")
}

// ServerName is the SNI of the inbound TLS and of its self-signed certificate.
func (s *Server) ServerName() string {
	if s.TLSServerName != "" {
		return s.TLSServerName
	}
	return defaultTLSServerName(s.Security, s.PublicAddress, s.RealityHandshakeServer)
}

// ClientFlow is the VLESS flow of a client (its own or the server's).
func (s *Server) ClientFlow(c *ServerClient) string {
	if c != nil && c.Flow != "" {
		return c.Flow
	}
	return s.Flow
}

// ClientRouting returns a client's effective routing mode and section.
func (s *Server) ClientRouting(c *ServerClient) (string, string) {
	if c.RoutingMode != "" {
		return c.RoutingMode, c.RoutingSection
	}
	return s.RoutingMode, s.RoutingSection
}

// FirewallPorts tells whether an enabled server listens for TCP and/or UDP clients, and
// so which ports its firewall opening covers.
func (s *Server) FirewallPorts() (tcp, udp bool) {
	switch s.Protocol {
	case "hysteria2", "tuic":
		return false, true
	case "mieru":
		return s.Transport != "UDP", s.Transport == "UDP"
	case "trusttunnel":
		switch s.Network {
		case ServerNetworkUDP:
			return false, true
		case ServerNetworkBoth:
			return true, true
		default:
			return true, false
		}
	case "shadowsocks":
		return true, true
	default:
		return true, false
	}
}

func defaultTLSServerName(security, publicAddress, realityServer string) string {
	if security == ServerSecurityReality {
		if realityServer != "" {
			return realityServer
		}
		return "www.microsoft.com"
	}
	_, ipErr := netip.ParseAddr(publicAddress)
	if publicAddress != "" && ipErr != nil && validServerHost(publicAddress) {
		return strings.ToLower(publicAddress)
	}
	return "prohod.local"
}

func validServerHost(text string) bool {
	if text == "" || len(text) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(text, ".")
	if trimmed == "" {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if !serverHostLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// ValidPublicAddress tells whether text is an external host name or IPv4/IPv6 address,
// not a wildcard address such as 0.0.0.0 or ::.
func ValidPublicAddress(text string) bool {
	if addr, err := netip.ParseAddr(text); err == nil {
		return !addr.IsUnspecified() && addr.Zone() == ""
	}
	onlyDigitsDots := true
	for i := 0; i < len(text); i++ {
		if (text[i] < '0' || text[i] > '9') && text[i] != '.' {
			onlyDigitsDots = false
			break
		}
	}
	if onlyDigitsDots {
		return false
	}
	return validServerHost(text)
}

func validServerAbsPath(text string) bool {
	return strings.HasPrefix(text, "/") && path.Clean(text) == text && len(text) <= 1024 &&
		strings.IndexFunc(text, unicode.IsControl) < 0
}

func validServerUserValue(text string, ascii bool) bool {
	if len(text) > 255 || strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return false
	}
	if ascii {
		for i := 0; i < len(text); i++ {
			if text[i] < 0x21 || text[i] > 0x7e {
				return false
			}
		}
	}
	return true
}

func validBase64Key32(text string) bool {
	b, err := base64.RawURLEncoding.DecodeString(text)
	return err == nil && len(b) == 32
}

// VLESSDecryptionPrivateKey reads the 32-byte private key out of a server decryption setting.
func VLESSDecryptionPrivateKey(decryption string) ([]byte, bool) {
	parts := strings.Split(decryption, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return nil, false
	}
	key, err := base64.RawURLEncoding.DecodeString(parts[len(parts)-1])
	if err != nil || len(key) != 32 {
		return nil, false
	}
	return key, true
}

// VLESSDecryptionFor builds a server's decryption string from its mode and private key.
func VLESSDecryptionFor(mode string, privateKey []byte) string {
	return "mlkem768x25519plus." + mode + ".600s." + base64.RawURLEncoding.EncodeToString(privateKey)
}

// VLESSClientEncryptionFor builds a client's encryption string from mode and public key.
func VLESSClientEncryptionFor(mode string, publicKey []byte) string {
	return "mlkem768x25519plus." + mode + ".0rtt." + base64.RawURLEncoding.EncodeToString(publicKey)
}

func serverUsername(name, sectionName string) string {
	if serverUsernameRE.MatchString(name) {
		return name
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '@' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	base := strings.Trim(b.String(), "_.-")
	if base == "" {
		base = "user"
	}
	sum := sha256.Sum256([]byte(sectionName + "\x00" + name))
	suffix := "_" + hex.EncodeToString(sum[:3])
	if len(base)+len(suffix) > 64 {
		base = base[:64-len(suffix)]
	}
	return base + suffix
}

func serverUsesUsername(protocol string) bool {
	switch protocol {
	case "mixed", "http", "socks", "trusttunnel", "mieru":
		return true
	}
	return false
}

func serverUsesUUID(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "tuic":
		return true
	}
	return false
}

func serverSecurityAllowed(protocol, security string) bool {
	switch protocol {
	case "vless", "trojan":
		return security == "none" || security == "tls" || security == "reality"
	case "vmess":
		return security == "none" || security == "tls"
	case "anytls", "hysteria2", "tuic", "trusttunnel":
		return security == "tls"
	default:
		return security == "none"
	}
}

// ReservedServerPorts are ports of Prohod itself a VPN server must not bind.
func ReservedServerPorts(c *Config) map[int]string {
	reserved := map[int]string{
		dataplane.DNSPort:                     "Prohod DNS inbound",
		dataplane.ClashAPIPort:                "Clash API",
		dataplane.TProxyPort:                  "Prohod TPROXY inbound",
		dataplane.OthersTProxyPort:            "Prohod other-networks TPROXY inbound",
		dataplane.BitTorrentTProxyPort:        "BitTorrent TPROXY inbound",
		dataplane.BitTorrentLANTProxyPort:     "BitTorrent LAN TPROXY inbound",
		dataplane.BitTorrentCheckTProxyPort:   "BitTorrent check TPROXY inbound",
		dataplane.BitTorrentSuspectTProxyPort: "BitTorrent suspect TPROXY inbound",
		1603:                                  "probe dead-end port",
	}
	if c != nil {
		for i := range c.Sections {
			text := strings.TrimSpace(c.Sections[i].MixedProxyPort)
			if port, ok := serverPort(text); ok && port >= 1 && port <= 65535 {
				reserved[port] = "mixed proxy of rule " + c.Sections[i].Name
			}
		}
	}
	return reserved
}

func loadServers(parsed *uci.Package, c *Config) error {
	indexByName := make(map[string]int)
	for _, sec := range parsed.SectionsOfType("server") {
		if found := parsed.Section(sec.Name); found != nil && found.Type != "server" {
			return fmt.Errorf("VPN server section name %s is also used by a %s section", sec.Name, found.Type)
		}
		if _, twice := indexByName[sec.Name]; twice {
			continue
		}
		protocol := getOpt(sec, "protocol", "vless")
		security := getOpt(sec, "security", DefaultServerSecurity(protocol))
		publicAddress := cleanPublicAddress(sec.Get("public_address"))
		realityServer := getOpt(sec, "reality_handshake_server", "www.microsoft.com")
		method := ""
		if protocol == "shadowsocks" {
			method = getOpt(sec, "method", DefaultServerMethod())
		}
		c.Servers = append(c.Servers, Server{
			Name:                     sec.Name,
			Label:                    getOpt(sec, "label", sec.Name),
			Enabled:                  sec.Bool("enabled", false),
			Protocol:                 protocol,
			Listen:                   getOpt(sec, "listen", "0.0.0.0"),
			ListenPort:               strings.TrimSpace(sec.Get("listen_port")),
			OpenFirewall:             sec.Bool("open_firewall", true),
			ListenInterfaces:         strings.Fields(sec.Get("listen_interfaces")),
			PublicAddress:            publicAddress,
			Security:                 security,
			TLSServerName:            getOpt(sec, "tls_server_name", defaultTLSServerName(security, publicAddress, realityServer)),
			TLSCertificatePath:       strings.TrimSpace(sec.Get("tls_certificate_path")),
			TLSKeyPath:               strings.TrimSpace(sec.Get("tls_key_path")),
			RealityHandshakeServer:   realityServer,
			RealityHandshakePort:     getOpt(sec, "reality_handshake_port", "443"),
			RealityPrivateKey:        sec.Get("reality_private_key"),
			RealityPublicKey:         sec.Get("reality_public_key"),
			RealityShortID:           sec.Get("reality_short_id"),
			Flow:                     sec.Get("flow"),
			VLESSEncryption:          getOpt(sec, "vless_encryption", "none"),
			VLESSDecryption:          sec.Get("vless_decryption"),
			VLESSEncryptionPublicKey: sec.Get("vless_encryption_public_key"),
			Method:                   method,
			Network:                  getOpt(sec, "network", ServerNetworkTCP),
			Transport:                strings.ToUpper(getOpt(sec, "transport", "TCP")),
			MTU:                      strings.TrimSpace(sec.Get("mtu")),
			TrafficPattern:           sec.Get("traffic_pattern"),
			AllowAnonymous:           sec.Bool("allow_anonymous", false),
			RoutingMode:              getOpt(sec, "routing_mode", ServerRoutingRules),
			RoutingSection:           sec.Get("routing_section"),
			CertDir:                  DefaultServerCertDir,
		})
		indexByName[sec.Name] = len(c.Servers) - 1
	}
	for _, row := range parsed.SectionsOfType("server_client") {
		name := getOpt(row, "name", row.Name)
		client := ServerClient{
			SectionName:    row.Name,
			Server:         row.Get("server"),
			Name:           name,
			Username:       serverUsername(name, row.Name),
			Enabled:        row.Bool("enabled", true),
			UUID:           row.Get("uuid"),
			Password:       row.Get("password"),
			Flow:           row.Get("flow"),
			RoutingMode:    row.Get("routing_mode"),
			RoutingSection: row.Get("routing_section"),
		}
		if idx, found := indexByName[client.Server]; found {
			c.Servers[idx].Clients = append(c.Servers[idx].Clients, client)
		} else {
			// Never delete or fail on a row whose parent was deleted by hand; plan ignores it.
			c.OrphanServerClients = append(c.OrphanServerClients, client)
		}
	}
	reserved := ReservedServerPorts(c)
	usedPorts := make(map[int]string)
	for i := range c.Servers {
		srv := &c.Servers[i]
		var sec *uci.Section
		for _, candidate := range parsed.SectionsOfType("server") {
			if candidate.Name == srv.Name {
				sec = candidate
				break
			}
		}
		if sec != nil {
			if err := validateServer(c, srv, sec, reserved, usedPorts); err != nil {
				return err
			}
		}
	}
	return nil
}

func getOpt(sec *uci.Section, name, def string) string {
	if v := sec.Get(name); v != "" {
		return v
	}
	return def
}

func cleanPublicAddress(text string) string {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		return text[1 : len(text)-1]
	}
	return text
}

func validateServer(c *Config, s *Server, _ *uci.Section, reserved map[int]string, usedPorts map[int]string) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("VPN server %s: %s", s.Name, fmt.Sprintf(format, args...))
	}
	if !serverSectionNameRE.MatchString(s.Name) {
		return fail("section name must be 1-64 characters of A-Z, a-z, 0-9, _")
	}
	if strings.IndexFunc(s.Label, unicode.IsControl) >= 0 || len(s.Label) > 128 {
		return fail("label must be one line of at most 128 characters")
	}
	if !slices.Contains(ServerProtocols, s.Protocol) {
		return fail("unknown protocol %q", s.Protocol)
	}
	if _, err := netip.ParseAddr(s.Listen); err != nil || strings.Contains(s.Listen, "%") {
		return fail("listen %q is not an IP address", s.Listen)
	}
	port, portOK := serverPort(s.ListenPort)
	if s.ListenPort != "" {
		if !portOK || port < 1 || port > 65535 {
			return fail("listen_port must be a number from 1 to 65535")
		}
	}
	if s.Enabled {
		if !portOK || port < 1 || port > 65535 {
			return fail("listen_port is required (1..65535) for an enabled server")
		}
		if why, isReserved := reserved[port]; isReserved {
			return fail("listen_port %d is reserved for %s", port, why)
		}
		if other, taken := usedPorts[port]; taken {
			return fail("listen_port %d is already used by enabled server %s", port, other)
		}
		usedPorts[port] = s.Name
	}
	if s.PublicAddress != "" && !ValidPublicAddress(s.PublicAddress) {
		return fail("public_address must be a domain name or an external IP address (not 0.0.0.0 or ::)")
	}
	for _, ifname := range s.ListenInterfaces {
		if !serverIfnameRE.MatchString(ifname) {
			return fail("listen_interfaces item %q is not a valid interface name (1-15 of A-Za-z0-9_.:@-)", ifname)
		}
	}
	if !serverSecurityAllowed(s.Protocol, s.Security) {
		return fail("security %q is not supported for protocol %s", s.Security, s.Protocol)
	}
	if (s.TLSCertificatePath == "") != (s.TLSKeyPath == "") {
		return fail("tls_certificate_path and tls_key_path must be set together")
	}
	if s.TLSCertificatePath != "" {
		if !validServerAbsPath(s.TLSCertificatePath) || !validServerAbsPath(s.TLSKeyPath) {
			return fail("tls_certificate_path and tls_key_path must be clean absolute paths")
		}
		if s.Security != ServerSecurityTLS {
			return fail("custom certificate paths are only used with security tls")
		}
	}
	if !validServerSNI(s.TLSServerName) {
		return fail("tls_server_name must be a host name or IP address")
	}
	if !validServerSNI(s.RealityHandshakeServer) {
		return fail("reality_handshake_server must be a host name or IP address")
	}
	if hp, ok := serverPort(s.RealityHandshakePort); !ok || hp < 1 || hp > 65535 {
		return fail("reality_handshake_port must be from 1 to 65535")
	}
	if s.RealityPrivateKey != "" && !validBase64Key32(s.RealityPrivateKey) {
		return fail("reality_private_key must be base64url of 32 bytes without padding")
	}
	if s.RealityPublicKey != "" && !validBase64Key32(s.RealityPublicKey) {
		return fail("reality_public_key must be base64url of 32 bytes without padding")
	}
	if s.RealityShortID != "" && !serverHexIDRE.MatchString(s.RealityShortID) {
		return fail("reality_short_id must be 2 to 16 hexadecimal digits (an even number)")
	}
	if s.Flow != "" && s.Flow != "xtls-rprx-vision" {
		return fail("flow %q is not supported (only xtls-rprx-vision)", s.Flow)
	}
	if s.Flow != "" && s.Protocol != "vless" {
		return fail("flow is only supported for protocol vless")
	}
	if s.VLESSEncryption != "none" && !slices.Contains(VLESSEncryptionModes, s.VLESSEncryption) {
		return fail("vless_encryption %q must be none, native, xorpub or random", s.VLESSEncryption)
	}
	if s.Protocol != "vless" && s.VLESSEncryption != "none" {
		return fail("vless_encryption is only for protocol vless")
	}
	if s.VLESSEncryption != "none" && s.VLESSDecryption != "" {
		_, ok := VLESSDecryptionPrivateKey(s.VLESSDecryption)
		parts := strings.Split(s.VLESSDecryption, ".")
		if !ok || len(parts) < 4 || parts[1] != s.VLESSEncryption || !validTicketTime(parts[2]) {
			return fail("vless_decryption does not match vless_encryption mode %s or has an invalid private key", s.VLESSEncryption)
		}
	}
	if s.VLESSEncryptionPublicKey != "" && !validBase64Key32(s.VLESSEncryptionPublicKey) {
		return fail("vless_encryption_public_key must be base64url of 32 bytes without padding")
	}
	if s.ClientFlow(nil) == "xtls-rprx-vision" && s.Protocol == "vless" && s.Security == ServerSecurityNone && s.VLESSEncryption == "none" {
		return fail("flow xtls-rprx-vision needs security tls, reality, or vless_encryption")
	}

	switch s.Protocol {
	case "shadowsocks":
		if !slices.Contains(ServerMethods, s.Method) {
			return fail("method %q is not in the supported AEAD set (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)", s.Method)
		}
	case "trusttunnel":
		switch s.Network {
		case ServerNetworkTCP, ServerNetworkUDP, ServerNetworkBoth:
		default:
			return fail("network %q must be tcp, udp or tcp_udp for trusttunnel", s.Network)
		}
	case "mieru":
		if s.Transport != "TCP" && s.Transport != "UDP" {
			return fail("transport %q must be TCP or UDP for mieru", s.Transport)
		}
		if s.MTU != "" {
			mtu, err := strconv.ParseUint(s.MTU, 10, 32)
			if err != nil || mtu < 576 || mtu > 65535 {
				return fail("mtu must be a number from 576 to 65535")
			}
		}
		if s.TrafficPattern != "" {
			if _, err := base64.StdEncoding.DecodeString(s.TrafficPattern); err != nil {
				return fail("traffic_pattern must be standard base64")
			}
		}
	}
	if s.AllowAnonymous && s.Protocol != "mixed" && s.Protocol != "http" && s.Protocol != "socks" {
		return fail("allow_anonymous is only allowed for mixed, http and socks")
	}

	var enabledClients int
	usernames := make(map[string]bool)
	for i := range s.Clients {
		cl := &s.Clients[i]
		if cl.Server != s.Name {
			cl.Server = s.Name
		}
		if cl.Name == "" || len(cl.Name) > 64 || strings.IndexFunc(cl.Name, unicode.IsControl) >= 0 {
			return fail("client %s: name must be 1-64 printable characters", cl.SectionName)
		}
		if serverUsesUsername(s.Protocol) && !serverUsernameRE.MatchString(cl.Name) {
			return fail("client %s: name must be a login of 1-64 characters from A-Za-z0-9_.@-", cl.SectionName)
		}
		if serverUsesUsername(s.Protocol) {
			cl.Username = cl.Name
		}
		if cl.UUID != "" && !serverUUIDRE.MatchString(cl.UUID) {
			return fail("client %s: uuid is not a UUID of the form 8-4-4-4-12 hex digits", cl.SectionName)
		}
		if cl.Password != "" {
			if !validServerUserValue(cl.Password, s.Protocol == "mixed" || s.Protocol == "http" || s.Protocol == "socks") {
				return fail("client %s: password has control characters or is longer than 255 bytes", cl.SectionName)
			}
		}
		if cl.Flow != "" {
			if s.Protocol != "vless" || cl.Flow != "xtls-rprx-vision" {
				return fail("client %s: flow is only xtls-rprx-vision on a vless server", cl.SectionName)
			}
			if s.Security == ServerSecurityNone && s.VLESSEncryption == "none" {
				return fail("client %s: flow xtls-rprx-vision needs server security tls/reality or vless_encryption", cl.SectionName)
			}
		}
		switch cl.RoutingMode {
		case "", ServerRoutingDirect, ServerRoutingSection:
		default:
			return fail("client %s: routing_mode must be empty (inherit), direct or section", cl.SectionName)
		}
		if cl.RoutingMode == ServerRoutingSection {
			if cl.RoutingSection == "" && cl.Enabled && s.Enabled {
				return fail("client %s: routing_section is required with routing_mode section", cl.SectionName)
			}
			if cl.RoutingSection != "" {
				if err := checkServerRoutingSection(c, cl.RoutingSection, true); err != nil {
					return fail("client %s: %v", cl.SectionName, err)
				}
			}
		}
		if cl.Enabled {
			enabledClients++
			if usernames[cl.Username] {
				return fail("client login %q is used by more than one enabled client; logins must be unique", cl.Username)
			}
			usernames[cl.Username] = true
		}
	}
	if s.AllowAnonymous && enabledClients > 0 {
		return fail("allow_anonymous requires no enabled clients; disable them or turn allow_anonymous off")
	}
	if s.Enabled && !s.AllowAnonymous && enabledClients == 0 {
		return fail("at least one enabled client is required for protocol %s (refusing an unauthenticated server)", s.Protocol)
	}
	if s.RoutingMode != ServerRoutingRules && s.RoutingMode != ServerRoutingDirect && s.RoutingMode != ServerRoutingSection {
		return fail("routing_mode %q must be rules, direct or section", s.RoutingMode)
	}
	if s.RoutingMode == ServerRoutingSection {
		if s.RoutingSection == "" && s.Enabled {
			return fail("routing_section is required with routing_mode section")
		}
		if s.RoutingSection != "" {
			if err := checkServerRoutingSection(c, s.RoutingSection, true); err != nil {
				return fail("routing_section: %v", err)
			}
		}
	} else if s.RoutingSection != "" {
		if err := checkServerRoutingSection(c, s.RoutingSection, false); err != nil {
			return fail("routing_section fallback: %v", err)
		}
	}
	return nil
}

func checkServerRoutingSection(c *Config, name string, selectorOnly bool) error {
	sec := c.Section(name)
	if sec == nil {
		return fmt.Errorf("rule section %s does not exist", name)
	}
	if !sec.Enabled {
		return fmt.Errorf("rule section %s is disabled", name)
	}
	exit := c.Exit(sec)
	if exit == ExitNone {
		return fmt.Errorf("rule section %s has no servers or destination", name)
	}
	if selectorOnly && exit != ExitServers {
		return fmt.Errorf("rule section %s has no server selector outbound (it is direct or block)", name)
	}
	return nil
}

func validServerSNI(text string) bool {
	if addr, err := netip.ParseAddr(text); err == nil {
		return addr.Zone() == ""
	}
	return validServerHost(text)
}

func validTicketTime(text string) bool {
	if !strings.HasSuffix(text, "s") {
		return false
	}
	body := strings.TrimSuffix(text, "s")
	parts := strings.Split(body, "-")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseInt(part, 10, 64)
		if err != nil || n < 0 {
			return false
		}
	}
	return true
}
