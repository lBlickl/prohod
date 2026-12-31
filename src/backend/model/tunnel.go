package model

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// Limits of a tunnel profile, so a pasted file cannot make the settings or the engine build
// unbounded work.
const (
	MaxTunnelConfBytes = 256 * 1024
	MaxTunnelPeers     = 64
	maxTunnelIValueLen = 4096
)

// TunnelProfile is a parsed WireGuard or AmneziaWG .conf file. Amnezia holds the lowercase
// JSON fields of the engine's amnezia endpoint object (numbers for single values and int
// fields, "N-M" strings for ranges, strings for packets, booleans and base64 keys).
type TunnelProfile struct {
	PrivateKey string
	Addresses  []string
	MTU        uint32
	ListenPort uint16
	Amnezia    map[string]any
	Peers      []TunnelPeer
}

// TunnelPeer is one [Peer] block. Keepalive is a uint32 or an "N-M" string for the engine's
// option.Range, or nil when PersistentKeepalive is absent. Reserved holds three byte values
// (emitted as a JSON array of numbers, never base64).
type TunnelPeer struct {
	Address      string
	Port         uint16
	PublicKey    string
	PreSharedKey string
	AllowedIPs   []string
	Keepalive    any
	Reserved     []int
}

// Endpoint is the sing-box endpoint object of the profile, in plain values with no sing-box
// types. Any Amnezia option selects the full "amneziawg" endpoint type; a plain WireGuard
// profile is "wireguard". system is false (gVisor userspace stack). routingMark is set on the
// endpoint's dialer when non-zero (plan passes dataplane.OutboundMark so tunnel sockets bypass
// the router's transparent-proxy capture).
func (p *TunnelProfile) Endpoint(tag string, routingMark uint32) map[string]any {
	kind := "wireguard"
	if len(p.Amnezia) > 0 {
		kind = "amneziawg"
	}
	peers := make([]map[string]any, 0, len(p.Peers))
	for _, peer := range p.Peers {
		entry := map[string]any{
			"address":     peer.Address,
			"port":        int(peer.Port),
			"public_key":  peer.PublicKey,
			"allowed_ips": append([]string{}, peer.AllowedIPs...),
		}
		if peer.PreSharedKey != "" {
			entry["pre_shared_key"] = peer.PreSharedKey
		}
		if peer.Keepalive != nil {
			entry["persistent_keepalive_interval"] = peer.Keepalive
		}
		if len(peer.Reserved) > 0 {
			entry["reserved"] = append([]int{}, peer.Reserved...)
		}
		peers = append(peers, entry)
	}
	endpoint := map[string]any{
		"type":        kind,
		"tag":         tag,
		"system":      false,
		"address":     append([]string{}, p.Addresses...),
		"private_key": p.PrivateKey,
		"peers":       peers,
	}
	if p.MTU != 0 {
		endpoint["mtu"] = p.MTU
	}
	if p.ListenPort != 0 {
		endpoint["listen_port"] = int(p.ListenPort)
	}
	if routingMark != 0 {
		endpoint["routing_mark"] = routingMark
	}
	if len(p.Amnezia) > 0 {
		amnezia := make(map[string]any, len(p.Amnezia))
		for key, value := range p.Amnezia {
			amnezia[key] = value
		}
		endpoint["amnezia"] = amnezia
	}
	return endpoint
}

type tunnelFieldKind int

const (
	tunnelPlain tunnelFieldKind = iota
	tunnelInt
	tunnelRange
	tunnelPacket
	tunnelBool
	tunnelKey
)

type tunnelAmneziaField struct {
	key  string
	json string
	kind tunnelFieldKind
}

// Fields mirror every Amnezia field of option/wireguard.go in prohod-engine (Jc/Jmin/Jmax and
// S1-S4 are plain ints there, H1-H4 and the timing/padding fields are option.Range[uint32]).
var tunnelAmneziaFields = []tunnelAmneziaField{
	{"Jc", "jc", tunnelInt},
	{"Jmin", "jmin", tunnelInt},
	{"Jmax", "jmax", tunnelInt},
	{"S1", "s1", tunnelInt},
	{"S2", "s2", tunnelInt},
	{"S3", "s3", tunnelInt},
	{"S4", "s4", tunnelInt},
	{"H1", "h1", tunnelRange},
	{"H2", "h2", tunnelRange},
	{"H3", "h3", tunnelRange},
	{"H4", "h4", tunnelRange},
	{"I1", "i1", tunnelPacket},
	{"I2", "i2", tunnelPacket},
	{"I3", "i3", tunnelPacket},
	{"I4", "i4", tunnelPacket},
	{"I5", "i5", tunnelPacket},
	{"HeaderProtectionKey", "header_protection_key", tunnelKey},
	{"ContentPaddingAddition", "content_padding_addition", tunnelRange},
	{"RekeyAfterTime", "rekey_after_time", tunnelRange},
	{"RekeyTimeout", "rekey_timeout", tunnelRange},
	{"RejectAfterTime", "reject_after_time", tunnelRange},
	{"KeepaliveTimeout", "keepalive_timeout", tunnelRange},
	{"MaxHandshakeAttempts", "max_handshake_attempts", tunnelRange},
	{"RandomTrailers", "random_trailers", tunnelBool},
	{"DisableCookies", "disable_cookies", tunnelBool},
}

var tunnelPeerKeys = map[string]string{
	"publickey":           "PublicKey",
	"presharedkey":        "PresharedKey",
	"endpoint":            "Endpoint",
	"allowedips":          "AllowedIPs",
	"persistentkeepalive": "PersistentKeepalive",
	"reserved":            "Reserved",
}

var tunnelHooks = map[string]bool{
	"postup": true, "postdown": true, "preup": true, "predown": true,
}

func canonicalTunnelInterfaceKey(key string) string {
	lower := strings.ToLower(key)
	switch lower {
	case "privatekey":
		return "PrivateKey"
	case "address":
		return "Address"
	case "mtu":
		return "MTU"
	case "listenport":
		return "ListenPort"
	case "dns":
		return "DNS"
	case "table":
		return "Table"
	case "fwmark":
		return "FwMark"
	}
	for _, field := range tunnelAmneziaFields {
		if strings.ToLower(field.key) == lower {
			return field.key
		}
	}
	return ""
}

// ParseWireGuardConf parses a WireGuard or AmneziaWG .conf INI text. Comments are whole lines
// starting with # or ; (after spaces); inline comments are not stripped because I1-I5 packet
// descriptions may contain them. Section names are exact ([Interface] once, [Peer] one or
// more); key names match case-insensitively. Any duplicate key within a section, including
// critical keys such as PrivateKey or PublicKey, is rejected rather than resolved last-wins.
// DNS and Table are accepted and ignored: Prohod resolves DNS itself and captures traffic by
// its own routing rules. Script hooks (PreUp/PreDown/PostUp/PostDown) and a non-zero FwMark are
// rejected. Unknown keys are rejected to catch typos.
func ParseWireGuardConf(text string) (TunnelProfile, error) {
	if len(text) > MaxTunnelConfBytes {
		return TunnelProfile{}, fmt.Errorf("configuration is larger than %d KiB", MaxTunnelConfBytes/1024)
	}
	if strings.ContainsRune(text, '\x00') {
		return TunnelProfile{}, errors.New("configuration contains a NUL byte")
	}
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r", "")
	lines := strings.Split(text, "\n")

	var iface map[string]string
	var peerMaps []map[string]string
	var current map[string]string
	sectionName := ""
	seen := make(map[string]bool)
	for index, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") || strings.HasSuffix(line, "]") {
			if len(line) < 2 || line[0] != '[' || line[len(line)-1] != ']' {
				return TunnelProfile{}, fmt.Errorf("line %d: malformed section header %q", index+1, line)
			}
			name := line[1 : len(line)-1]
			seen = make(map[string]bool)
			switch name {
			case "Interface":
				if iface != nil {
					return TunnelProfile{}, errors.New("section [Interface] appears more than once")
				}
				iface = make(map[string]string)
				current, sectionName = iface, "Interface"
			case "Peer":
				if len(peerMaps) >= MaxTunnelPeers {
					return TunnelProfile{}, fmt.Errorf("more than %d [Peer] sections", MaxTunnelPeers)
				}
				peer := make(map[string]string)
				peerMaps = append(peerMaps, peer)
				current, sectionName = peer, "Peer"
			default:
				return TunnelProfile{}, fmt.Errorf("line %d: unknown section [%s]", index+1, name)
			}
			continue
		}
		if current == nil {
			return TunnelProfile{}, fmt.Errorf("line %d: key outside a section", index+1)
		}
		at := strings.IndexByte(line, '=')
		if at < 0 {
			return TunnelProfile{}, fmt.Errorf("line %d: expected Key = value, got %q", index+1, line)
		}
		rawKey, value := strings.TrimSpace(line[:at]), strings.TrimSpace(line[at+1:])
		if rawKey == "" {
			return TunnelProfile{}, fmt.Errorf("line %d: empty key", index+1)
		}
		if sectionName == "Interface" && tunnelHooks[strings.ToLower(rawKey)] {
			return TunnelProfile{}, fmt.Errorf("line %d: %s hook is a script: hooks are not executed by Prohod", index+1, rawKey)
		}
		var canonical string
		if sectionName == "Interface" {
			canonical = canonicalTunnelInterfaceKey(rawKey)
			if canonical == "" {
				return TunnelProfile{}, fmt.Errorf("line %d: unknown key %q in [Interface]", index+1, rawKey)
			}
		} else {
			canonical = tunnelPeerKeys[strings.ToLower(rawKey)]
			if canonical == "" {
				return TunnelProfile{}, fmt.Errorf("line %d: unknown key %q in [Peer]", index+1, rawKey)
			}
		}
		if seen[canonical] {
			return TunnelProfile{}, fmt.Errorf("line %d: duplicate key %s in [%s]", index+1, canonical, sectionName)
		}
		seen[canonical] = true
		current[canonical] = value
	}

	if iface == nil {
		return TunnelProfile{}, errors.New("missing [Interface] section")
	}
	if len(peerMaps) == 0 {
		return TunnelProfile{}, errors.New("configuration has no [Peer] section")
	}
	profile := TunnelProfile{Amnezia: make(map[string]any)}
	var err error
	profile.PrivateKey, err = tunnelKey32(iface["PrivateKey"], "PrivateKey")
	if err != nil {
		return TunnelProfile{}, err
	}
	if strings.TrimSpace(iface["Address"]) == "" {
		return TunnelProfile{}, errors.New("[Interface] needs at least one Address")
	}
	profile.Addresses, err = tunnelPrefixes(iface["Address"], "", true)
	if err != nil {
		return TunnelProfile{}, fmt.Errorf("Address: %w", err)
	}
	if raw, ok := iface["MTU"]; ok {
		mtu, err := parseTunnelUint(raw, 32)
		if err != nil || mtu < 1280 || mtu > 65535 {
			return TunnelProfile{}, fmt.Errorf("MTU must be a whole number from 1280 to 65535, got %q", raw)
		}
		profile.MTU = uint32(mtu)
	}
	if raw, ok := iface["ListenPort"]; ok {
		port, err := parseTunnelUint(raw, 16)
		if err != nil || port == 0 {
			return TunnelProfile{}, fmt.Errorf("ListenPort must be a port from 1 to 65535, got %q", raw)
		}
		profile.ListenPort = uint16(port)
	}
	if raw, ok := iface["FwMark"]; ok {
		mark, err := strconv.ParseUint(raw, 0, 32)
		if err != nil {
			return TunnelProfile{}, fmt.Errorf("FwMark must be a non-negative integer, got %q", raw)
		}
		if mark != 0 {
			return TunnelProfile{}, errors.New("FwMark is not supported: Prohod marks tunnel sockets with its own bypass mark")
		}
	}
	// DNS (Prohod handles DNS separately) and Table (Linux policy routing of wg-quick, which a
	// userspace sing-box endpoint does not use) are deliberately ignored; nothing is emitted.
	for _, field := range tunnelAmneziaFields {
		raw, ok := iface[field.key]
		if !ok {
			continue
		}
		var value any
		switch field.kind {
		case tunnelInt:
			number, err := parseTunnelUint(raw, 31)
			if err != nil {
				return TunnelProfile{}, fmt.Errorf("%s must be a whole number from 0 to %d, got %q", field.key, int64(math.MaxInt32), raw)
			}
			value = int(number)
		case tunnelRange:
			value, err = parseTunnelRange(raw)
			if err != nil {
				return TunnelProfile{}, fmt.Errorf("%s: %w", field.key, err)
			}
		case tunnelPacket:
			if err := validTunnelPacket(raw); err != nil {
				return TunnelProfile{}, fmt.Errorf("%s: %w", field.key, err)
			}
			value = raw
		case tunnelBool:
			switch strings.ToLower(raw) {
			case "1", "true":
				value = true
			case "0", "false":
				value = false
			default:
				return TunnelProfile{}, fmt.Errorf("%s must be 1 or 0 (true or false), got %q", field.key, raw)
			}
		case tunnelKey:
			value, err = tunnelKey32(raw, field.key)
			if err != nil {
				return TunnelProfile{}, err
			}
		}
		profile.Amnezia[field.json] = value
	}
	if len(profile.Amnezia) == 0 {
		profile.Amnezia = nil
	}

	profile.Peers = make([]TunnelPeer, 0, len(peerMaps))
	for index, values := range peerMaps {
		peer := TunnelPeer{}
		number := index + 1
		peer.PublicKey, err = tunnelKey32(values["PublicKey"], "PublicKey")
		if err != nil {
			return TunnelProfile{}, fmt.Errorf("peer %d: %w", number, err)
		}
		if values["PresharedKey"] != "" {
			peer.PreSharedKey, err = tunnelKey32(values["PresharedKey"], "PresharedKey")
			if err != nil {
				return TunnelProfile{}, fmt.Errorf("peer %d: %w", number, err)
			}
		}
		peer.Address, peer.Port, err = parseTunnelEndpoint(values["Endpoint"])
		if err != nil {
			return TunnelProfile{}, fmt.Errorf("peer %d Endpoint: %w", number, err)
		}
		peer.AllowedIPs, err = tunnelPrefixes(values["AllowedIPs"], "0.0.0.0/0", false)
		if err != nil {
			return TunnelProfile{}, fmt.Errorf("peer %d AllowedIPs: %w", number, err)
		}
		if raw, ok := values["PersistentKeepalive"]; ok {
			peer.Keepalive, err = parseTunnelRange(raw)
			if err != nil {
				return TunnelProfile{}, fmt.Errorf("peer %d PersistentKeepalive: %w", number, err)
			}
		}
		if raw, ok := values["Reserved"]; ok {
			parts := strings.Split(raw, ",")
			if len(parts) != 3 {
				return TunnelProfile{}, fmt.Errorf("peer %d Reserved must be three bytes 0-255 separated by commas, got %q", number, raw)
			}
			for _, part := range parts {
				byteValue, err := parseTunnelUint(strings.TrimSpace(part), 8)
				if err != nil {
					return TunnelProfile{}, fmt.Errorf("peer %d Reserved must be three bytes 0-255 separated by commas, got %q", number, raw)
				}
				peer.Reserved = append(peer.Reserved, int(byteValue))
			}
		}
		profile.Peers = append(profile.Peers, peer)
	}
	return profile, nil
}

func parseTunnelUint(text string, bits int) (uint64, error) {
	if text == "" {
		return 0, errors.New("empty number")
	}
	for _, character := range text {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("%q is not an unsigned decimal integer", text)
		}
	}
	return strconv.ParseUint(text, 10, bits)
}

func parseTunnelRange(text string) (any, error) {
	fromText, toText, isRange := strings.Cut(text, "-")
	if !isRange {
		value, err := parseTunnelUint(fromText, 32)
		if err != nil {
			return nil, fmt.Errorf("expected a uint32 integer or N-M range, got %q", text)
		}
		return uint32(value), nil
	}
	from, fromErr := parseTunnelUint(fromText, 32)
	to, toErr := parseTunnelUint(toText, 32)
	if fromErr != nil || toErr != nil || from > to {
		return nil, fmt.Errorf("expected N-M with N <= M (uint32), got %q", text)
	}
	return strconv.FormatUint(from, 10) + "-" + strconv.FormatUint(to, 10), nil
}

func tunnelKey32(text string, field string) (string, error) {
	if text == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		raw, err = base64.RawStdEncoding.Strict().DecodeString(text)
	}
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("%s must be 32 bytes in base64", field)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func tunnelPrefixes(text string, fallback string, required bool) ([]string, error) {
	if strings.TrimSpace(text) == "" {
		if fallback != "" {
			return []string{fallback}, nil
		}
		if required {
			return nil, errors.New("Address is required")
		}
		return nil, nil
	}
	var result []string
	for _, part := range strings.Split(text, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("empty address or prefix in %q", text)
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil || prefix.Addr().Zone() != "" {
				return nil, fmt.Errorf("%q is not a valid IP prefix", item)
			}
			item = prefix.String()
		} else {
			address, err := netip.ParseAddr(item)
			if err != nil || address.Zone() != "" {
				return nil, fmt.Errorf("%q is not a valid IP address", item)
			}
			bits := 128
			if address.Is4() {
				bits = 32
			}
			item = netip.PrefixFrom(address, bits).String()
		}
		if !containsString(result, item) {
			result = append(result, item)
		}
	}
	return result, nil
}

func containsString(list []string, item string) bool {
	for _, existing := range list {
		if existing == item {
			return true
		}
	}
	return false
}

func validTunnelPacket(text string) error {
	if text == "" || strings.TrimSpace(text) == "" {
		return errors.New("packet description must not be empty")
	}
	if len(text) > maxTunnelIValueLen {
		return fmt.Errorf("packet description is longer than %d characters", maxTunnelIValueLen)
	}
	for _, character := range text {
		if unicode.IsControl(character) {
			return errors.New("packet description contains a control character")
		}
	}
	return nil
}

func parseTunnelEndpoint(text string) (string, uint16, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil || host == "" || portText == "" {
		return "", 0, fmt.Errorf("expected host:port or [IPv6]:port, got %q", text)
	}
	if len(host) > 253 || strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		strings.ContainsAny(host, "/@?#[]") {
		return "", 0, fmt.Errorf("invalid endpoint host %q", host)
	}
	if _, parseErr := netip.ParseAddr(host); parseErr != nil {
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", 0, fmt.Errorf("invalid endpoint host %q", host)
			}
			for _, character := range label {
				if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-') {
					return "", 0, fmt.Errorf("invalid endpoint host %q", host)
				}
			}
		}
	}
	port, err := parseTunnelUint(portText, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("endpoint port must be from 1 to 65535, got %q", portText)
	}
	return host, uint16(port), nil
}

// ValidateTunnelDetours checks the tunnel_detour options of tunnel sources: a detour names an
// existing source section (or SourceDirect), never the tunnel itself, and never forms a cycle
// of tunnel detours (a chain entering a cycle is refused too). Errors are returned by source
// section name for tunnel sources whose detour cannot be used.
func ValidateTunnelDetours(sources []Source) map[string]error {
	byName := make(map[string]*Source, len(sources))
	for index := range sources {
		if _, exists := byName[sources[index].Name]; !exists {
			byName[sources[index].Name] = &sources[index]
		}
	}
	next := make(map[string]string)
	invalid := make(map[string]error)
	for index := range sources {
		source := &sources[index]
		if source.Type != "tunnel" || strings.TrimSpace(source.TunnelDetour) == "" {
			continue
		}
		detour := strings.TrimSpace(source.TunnelDetour)
		switch {
		case detour == source.Name:
			invalid[source.Name] = fmt.Errorf("tunnel detour cannot point to its own source %s", source.Name)
			continue
		case detour == SourceDirect:
			next[source.Name] = detour
		default:
			if byName[detour] == nil {
				invalid[source.Name] = fmt.Errorf("tunnel detour names a source %s that does not exist", detour)
				continue
			}
			next[source.Name] = detour
		}
	}
	for start := range next {
		if _, already := invalid[start]; already {
			continue
		}
		chain := []string{start}
		seen := map[string]int{start: 0}
		current := next[start]
		for current != SourceDirect {
			if at, looped := seen[current]; looped {
				cycle := append([]string{}, chain[at:]...)
				cycle = append(cycle, current)
				invalid[start] = fmt.Errorf("tunnel detour cycle: %s", strings.Join(cycle, " -> "))
				break
			}
			seen[current] = len(chain)
			chain = append(chain, current)
			follow, ok := next[current]
			if !ok {
				break
			}
			current = follow
		}
	}
	return invalid
}
