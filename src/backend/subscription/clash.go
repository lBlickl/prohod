package subscription

import (
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Bounds of the YAML tree and the list before proxies are mapped. Following aliases is
// counted with the node budget and the depth limit, so a billion-laughs document or a
// self-referential anchor is refused before any map is built.
const (
	maxYAMLNodes     = 150000
	maxYAMLDepth     = 64
	maxYAMLProxyMaps = maxSubscriptionServers
)

// readClash reads a Clash / mihomo YAML document's proxies: list. Each entry becomes a
// sing-box outbound of plain Go maps, which goes through convertSingBox (sing-box option
// normalization and the engine's link decoder) as a sing-box JSON outbound does; an entry
// of an unsupported type or with an unsupported plugin or transport is skipped with its
// reason, never the list.
func readClash(reading *reading, content []byte, codec Codec) ([]Server, int, error) {
	entries, err := clashProxyNodes(content)
	if err != nil {
		return nil, 0, err
	}
	total := len(entries)
	if len(entries) > maxYAMLProxyMaps {
		entries = entries[:maxYAMLProxyMaps]
	}
	maps := make([]map[string]any, len(entries))
	kinds := make(map[string]string, len(entries))
	for index, node := range entries {
		maps[index], _ = nodeValue(node, 0).(map[string]any)
		if name := strings.TrimSpace(clashString(maps[index], "name")); name != "" {
			if _, seen := kinds[name]; !seen {
				kinds[name] = strings.ToLower(clashString(maps[index], "type"))
			}
		}
	}
	var servers []Server
	seen := make(map[string]bool)
	for _, m := range maps {
		if !reading.goes() {
			return nil, 0, reading.failure
		}
		name := ""
		isMap := m != nil
		if isMap {
			name = clashString(m, "name")
		}
		name = cleanName(name, len(servers)+1)
		var server Server
		if !isMap {
			server = Server{Name: name, Reason: "a proxy entry of the Clash configuration is not a mapping"}
		} else {
			server = clashProxy(m, name, kinds, codec)
			server.Name = name
		}
		if !reading.takes(&server) {
			return nil, 0, reading.failure
		}
		key := server.ID + "\x00" + server.Name
		if server.ID == "" {
			key = "\x00" + server.Link + "\x00" + server.Reason + "\x00" + server.Name
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		servers = append(servers, server)
	}
	return servers, total, nil
}

func clashProxyNodes(content []byte) ([]*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, fail("clash", true, "the provider sent a Clash configuration that is not valid YAML")
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fail("clash", true, "the provider sent YAML that is not a mapping with a proxies list")
	}
	root := doc.Content[0]
	if !withinYAMLBudget(root) {
		return nil, fail("clash", true, "the Clash configuration nests too deeply or expands aliases too many times")
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		key := root.Content[index]
		if key.Kind == yaml.ScalarNode && key.Value == "proxies" {
			list := root.Content[index+1]
			if list.Kind != yaml.SequenceNode {
				return nil, fail("clash", true, "the proxies of the Clash configuration are not a list")
			}
			return list.Content, nil
		}
	}
	return nil, fail("clash", true, "the Clash configuration has no proxies list")
}

func withinYAMLBudget(root *yaml.Node) bool {
	count := 0
	var walk func(n *yaml.Node, depth int) bool
	walk = func(n *yaml.Node, depth int) bool {
		if n == nil || depth > maxYAMLDepth {
			return false
		}
		count++
		if count > maxYAMLNodes {
			return false
		}
		if n.Kind == yaml.AliasNode {
			return walk(n.Alias, depth+1)
		}
		for _, child := range n.Content {
			if !walk(child, depth+1) {
				return false
			}
		}
		return true
	}
	return walk(root, 0)
}

func nodeValue(n *yaml.Node, depth int) any {
	if n == nil || depth > maxYAMLDepth {
		return nil
	}
	if n.Kind == yaml.AliasNode {
		return nodeValue(n.Alias, depth+1)
	}
	switch n.Kind {
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for index := 0; index+1 < len(n.Content); index += 2 {
			key := n.Content[index]
			if key.Kind == yaml.AliasNode {
				key = key.Alias
			}
			if key != nil {
				m[key.Value] = nodeValue(n.Content[index+1], depth+1)
			}
		}
		return m
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, child := range n.Content {
			out = append(out, nodeValue(child, depth+1))
		}
		return out
	case yaml.ScalarNode:
		var value any
		if err := n.Decode(&value); err != nil {
			return n.Value
		}
		if t, isTime := value.(time.Time); isTime {
			return t.Format(time.RFC3339)
		}
		return value
	}
	return nil
}

func clashString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func clashBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

func clashMap(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func clashInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), int64(int(n)) == n
	case uint64:
		return int(n), n <= 1<<30
	case float64:
		return int(n), n == float64(int(n))
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(n))
		return parsed, err == nil
	case json.Number:
		parsed, err := n.Int64()
		return int(parsed), err == nil
	}
	return 0, false
}

// clashServerPort checks the single port of a proxy.
func clashServerPort(m map[string]any) (int, string) {
	if p, ok := clashInt(m["port"]); ok && p >= 1 && p <= 65535 {
		return p, ""
	}
	if first, _, reason := clashPorts(m, false); reason == "" {
		return first, ""
	}
	return 0, "the port of the Clash server is missing or invalid"
}

// clashPorts parses Clash ports ("443", "443,8443", "8000-9000", a list of them) into a
// first port for the link authority and a list of port ranges in the format sing-box's
// server_ports reads (colon between range ends), or hyphens when colon is false. A single
// plain port gives no second list, so the outbound is the one a link of that port makes.
func clashPorts(m map[string]any, hyphen bool) (first int, ports []string, reason string) {
	raw, hasPorts := m["ports"]
	if !hasPorts {
		raw = m["port"]
	}
	var items []any
	switch v := raw.(type) {
	case []any:
		items = v
	case string:
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				items = append(items, part)
			}
		}
	default:
		if raw != nil {
			items = []any{raw}
		}
	}
	if len(items) == 0 || len(items) > 256 {
		return 0, nil, "the ports of the Clash server are missing or too many"
	}
	seen := make(map[string]bool)
	simpleSingle := len(items) == 1
	for _, item := range items {
		text := ""
		if s, ok := item.(string); ok {
			text = strings.TrimSpace(s)
		} else if n, ok := clashInt(item); ok {
			text = strconv.Itoa(n)
		}
		if text == "" {
			return 0, nil, "the ports of the Clash server are invalid"
		}
		loText, hiText, isRange := strings.Cut(text, "-")
		if !isRange {
			loText, hiText, isRange = strings.Cut(text, ":")
		}
		if isRange {
			simpleSingle = false
		}
		if !isRange {
			hiText = loText
		}
		lo, errLo := strconv.Atoi(strings.TrimSpace(loText))
		hi, errHi := strconv.Atoi(strings.TrimSpace(hiText))
		if errLo != nil || errHi != nil || lo < 1 || hi > 65535 || lo > hi {
			return 0, nil, "a port range of the Clash server is invalid"
		}
		sep := ":"
		if hyphen {
			sep = "-"
		}
		entry := strconv.Itoa(lo) + sep + strconv.Itoa(hi)
		if hyphen && lo == hi {
			entry = strconv.Itoa(lo)
		}
		if first == 0 {
			first = lo
		}
		if !seen[entry] {
			seen[entry] = true
			ports = append(ports, entry)
		}
	}
	if !hyphen && simpleSingle && len(ports) == 1 {
		ports = nil
	}
	return first, ports, ""
}

func clashTLS(m map[string]any, defaultEnabled bool) map[string]any {
	reality := clashMap(m, "reality-opts")
	enabled := defaultEnabled || clashBool(m, "tls") || (reality != nil && len(reality) > 0)
	if !enabled {
		return nil
	}
	tls := map[string]any{"enabled": true}
	sni := clashString(m, "sni")
	if sni == "" {
		sni = clashString(m, "servername")
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if clashBool(m, "skip-cert-verify") {
		tls["insecure"] = true
	}
	if fp := clashString(m, "client-fingerprint"); fp != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	switch alpn := m["alpn"].(type) {
	case string:
		if strings.TrimSpace(alpn) != "" {
			tls["alpn"] = clashStringList(alpn)
		}
	case []any:
		if list := stringListFromAny(alpn); len(list) > 0 {
			tls["alpn"] = alpnList(list)
		}
	}
	if reality != nil {
		pub := ""
		if v, ok := reality["public-key"].(string); ok {
			pub = strings.TrimSpace(v)
		}
		if pub != "" {
			r := map[string]any{"enabled": true, "public_key": pub}
			if sid, ok := reality["short-id"].(string); ok && strings.TrimSpace(sid) != "" {
				r["short_id"] = strings.TrimSpace(sid)
			}
			tls["reality"] = r
		}
	}
	return tls
}

func clashStringList(text string) any {
	if strings.Contains(text, ",") {
		return alpnList(stringList(strings.Split(text, ",")))
	}
	return strings.TrimSpace(text)
}

func alpnList(list []string) any {
	if len(list) == 1 {
		return list[0]
	}
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func stringList(items []string) []string {
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func clashStringSlice(value any) []string {
	switch v := value.(type) {
	case string:
		return stringList([]string{v})
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func clashHeaders(value any) map[string]any {
	m, _ := value.(map[string]any)
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for key, raw := range m {
		switch v := raw.(type) {
		case string:
			out[key] = v
		case []any:
			if list := stringListFromAny(v); len(list) > 0 {
				out[key] = alpnList(list)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stringListFromAny(items []any) []string {
	var out []string
	for _, item := range items {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// clashTransport maps network and ws-opts / grpc-opts / http-opts to sing-box transport.
// tcp (or no network) gives nil transport; an unknown network is refused so a server never
// goes out on another transport than its provider wrote.
func clashTransport(m map[string]any) (map[string]any, string) {
	rawNet := m["network"]
	network := ""
	if rawNet != nil {
		s, ok := rawNet.(string)
		if !ok {
			return nil, "the network of the Clash server is not a name"
		}
		network = strings.ToLower(strings.TrimSpace(s))
	}
	switch network {
	case "", "tcp":
		return nil, ""
	case "ws":
		t := map[string]any{"type": "ws"}
		if opts := clashMap(m, "ws-opts"); opts != nil {
			if path, ok := opts["path"].(string); ok && strings.TrimSpace(path) != "" {
				t["path"] = strings.TrimSpace(path)
			}
			if headers := clashHeaders(opts["headers"]); headers != nil {
				t["headers"] = headers
			}
			if n, ok := clashInt(opts["max-early-data"]); ok && n > 0 {
				t["max_early_data"] = n
			}
			if name, ok := opts["early-data-header-name"].(string); ok && strings.TrimSpace(name) != "" {
				t["early_data_header_name"] = strings.TrimSpace(name)
			}
		}
		return t, ""
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if opts := clashMap(m, "grpc-opts"); opts != nil {
			if service, ok := opts["grpc-service-name"].(string); ok && strings.TrimSpace(service) != "" {
				t["service_name"] = strings.TrimSpace(service)
			}
		}
		return t, ""
	case "http", "h2":
		t := map[string]any{"type": "http"}
		if opts := clashMap(m, "http-opts"); opts != nil {
			switch path := opts["path"].(type) {
			case string:
				if path != "" {
					t["path"] = path
				}
			case []any:
				if list := stringListFromAny(path); len(list) > 0 {
					t["path"] = list[0]
				}
			}
			if headers := clashHeaders(opts["headers"]); headers != nil {
				t["headers"] = headers
				if host, ok := headers["Host"]; ok {
					t["host"] = host
				}
			}
		}
		return t, ""
	default:
		return nil, "unsupported network " + network + " of a Clash proxy"
	}
}

func clashBandwidth(v any) (int, string) {
	if v == nil {
		return 0, ""
	}
	if n, ok := clashInt(v); ok {
		if n > 0 && n < 10000000 {
			return n, ""
		}
		return 0, "bandwidth must be a positive number of Mbps"
	}
	if s, ok := v.(string); ok {
		s = strings.TrimSpace(s)
		end := 0
		for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == '.') {
			end++
		}
		var f float64
		if end > 0 {
			if _, err := fmtSscan(s[:end], &f); err == nil && f > 0 && f < 10000000 {
				return int(f + 0.5), ""
			}
		}
	}
	return 0, "bandwidth must be a positive number of Mbps"
}

func fmtSscan(text string, out *float64) (int, error) {
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, err
	}
	*out = v
	return 1, nil
}

// mapSSPlugin maps Clash or SIP008 plugin options of obfs-local and v2ray-plugin into the
// plugin_opts string sing-box's SIP003 reader parses. Any option of the plugin that has no
// mapping is refused with a reason rather than silently dropped. Returns (plugin_opts, reason).
func mapSSPlugin(plugin string, opts any) (string, string) {
	switch plugin {
	case "obfs-local", "v2ray-plugin":
	default:
		if optionName(plugin) {
			return "", "unsupported Shadowsocks plugin " + plugin
		}
		return "", "unsupported Shadowsocks plugin"
	}
	if opts == nil {
		return "", ""
	}
	if text, ok := opts.(string); ok {
		// the engine's link decoder checks plugin_opts (syntax and the cert file option)
		return text, ""
	}
	m, isMap := opts.(map[string]any)
	if !isMap {
		return "", "the options of the Shadowsocks plugin are not a mapping or a string"
	}
	var pairs [][2]string
	add := func(key, value string) { pairs = append(pairs, [2]string{key, value}) }
	switch plugin {
	case "obfs-local":
		for key, value := range m {
			if value == nil {
				continue
			}
			switch key {
			case "mode":
				s, ok := value.(string)
				if !ok || (s != "http" && s != "tls") {
					return "", "unsupported mode of the obfs-local plugin"
				}
				add("obfs", s)
			case "obfs":
				s, ok := value.(string)
				if !ok {
					return "", "unsupported obfs of the obfs-local plugin"
				}
				add("obfs", s)
			case "host", "obfs-host":
				s, ok := value.(string)
				if !ok {
					return "", "unsupported obfs-host of the obfs-local plugin"
				}
				add("obfs-host", s)
			default:
				return "", unsupportedPluginOpt(key)
			}
		}
	case "v2ray-plugin":
		seenHost, seenPath := false, false
		for key, value := range m {
			if value == nil {
				continue
			}
			switch key {
			case "mode":
				s, ok := value.(string)
				if !ok || (s != "websocket" && s != "quic") {
					return "", "unsupported mode of the v2ray-plugin plugin"
				}
				add("mode", s)
			case "host":
				s, ok := value.(string)
				if !ok || seenHost {
					return "", "invalid host of the v2ray-plugin plugin"
				}
				seenHost = true
				add("host", s)
			case "path":
				s, ok := value.(string)
				if !ok || seenPath {
					return "", "invalid path of the v2ray-plugin plugin"
				}
				seenPath = true
				add("path", s)
			case "tls":
				if b, ok := value.(bool); ok && b {
					pairs = append(pairs, [2]string{"tls", ""})
				} else if _, isBool := value.(bool); !isBool {
					return "", "invalid tls option of the v2ray-plugin plugin"
				}
			case "mux":
				switch v := value.(type) {
				case bool:
					if v {
						add("mux", "1")
					}
				default:
					if n, ok := clashInt(value); ok && n >= 1 {
						add("mux", strconv.Itoa(n))
					} else if n, ok := clashInt(value); ok && n == 0 {
						continue
					} else {
						return "", "invalid mux option of the v2ray-plugin plugin"
					}
				}
			default:
				return "", unsupportedPluginOpt(key)
			}
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })
	var parts []string
	for _, pair := range pairs {
		if pair[1] == "" {
			parts = append(parts, escapePluginArg(pair[0]))
		} else {
			parts = append(parts, escapePluginArg(pair[0])+"="+escapePluginArg(pair[1]))
		}
	}
	return strings.Join(parts, ";"), ""
}

func unsupportedPluginOpt(key string) string {
	if optionName(key) {
		return "unsupported option " + key + " of the Shadowsocks plugin"
	}
	return "unsupported option of the Shadowsocks plugin"
}

func escapePluginArg(s string) string {
	return strings.NewReplacer(`\`, `\\`, `;`, `\;`, `=`, `\=`).Replace(s)
}

// clashProxy maps one Clash proxy mapping to a Server. name is already cleaned.
func clashProxy(m map[string]any, name string, kinds map[string]string, codec Codec) Server {
	skip := func(reason string) Server { return Server{Name: name, Reason: reason} }
	typ := strings.ToLower(clashString(m, "type"))
	if typ == "" {
		return skip("the Clash proxy entry has no type")
	}
	if typ == "ssr" || typ == "shadowsocksr" {
		return skip("unsupported Clash proxy type ssr (ShadowsocksR)")
	}
	serverHost := clashString(m, "server")
	if serverHost == "" || strings.ContainsAny(serverHost, " \t\r\n\x00") {
		return skip("the Clash proxy has no server address")
	}
	if typ == "mieru" {
		return clashMieru(m, serverHost, name, codec)
	}
	port, portReason := clashServerPort(m)
	if portReason != "" {
		return skip(portReason)
	}
	fields := map[string]any{"server": serverHost, "server_port": port}
	if detour := clashString(m, "dialer-proxy"); detour != "" {
		// convertSingBox drops it and tells in Notes that prohod connects it directly
		fields["detour"] = detour
	}
	kind := ""
	switch typ {
	case "ss", "shadowsocks":
		kind = "shadowsocks"
		cipher := clashString(m, "cipher")
		password, hasPass := m["password"].(string)
		if cipher == "" || !hasPass || password == "" {
			return skip("the Clash Shadowsocks server needs cipher and password")
		}
		fields["method"], fields["password"] = cipher, password
		if plugin := clashString(m, "plugin"); plugin != "" {
			opts := m["plugin-opts"]
			pluginOpts, reason := mapSSPlugin(plugin, opts)
			if reason != "" {
				return skip(reason)
			}
			fields["plugin"] = plugin
			if pluginOpts != "" {
				fields["plugin_opts"] = pluginOpts
			}
		} else if m["plugin-opts"] != nil {
			return skip("Clash plugin-opts is set without a plugin")
		}
	case "vmess":
		kind = "vmess"
		uuid := clashString(m, "uuid")
		if uuid == "" {
			return skip("the Clash VMess server has no uuid")
		}
		fields["uuid"] = uuid
		if alter, ok := clashInt(m["alterId"]); ok && alter != 0 {
			fields["alter_id"] = alter
		}
		if cipher := clashString(m, "cipher"); cipher != "" {
			fields["security"] = cipher
		}
		if tls := clashTLS(m, false); tls != nil {
			fields["tls"] = tls
		}
		transport, reason := clashTransport(m)
		if reason != "" {
			return skip(reason)
		}
		if transport != nil {
			fields["transport"] = transport
		}
	case "vless":
		kind = "vless"
		uuid := clashString(m, "uuid")
		if uuid == "" {
			return skip("the Clash VLESS server has no uuid")
		}
		fields["uuid"] = uuid
		if flow := clashString(m, "flow"); flow != "" {
			fields["flow"] = flow
		}
		if enc := m["encryption"]; enc != nil {
			if text, ok := enc.(string); ok && text != "" {
				fields["encryption"] = text
			}
		}
		if tls := clashTLS(m, false); tls != nil {
			fields["tls"] = tls
		}
		transport, reason := clashTransport(m)
		if reason != "" {
			return skip(reason)
		}
		if transport != nil {
			fields["transport"] = transport
		}
	case "trojan":
		kind = "trojan"
		password, ok := m["password"].(string)
		if !ok || password == "" {
			return skip("the Clash Trojan server has no password")
		}
		fields["password"] = password
		if tls := clashTLS(m, true); tls != nil {
			fields["tls"] = tls
		}
		transport, reason := clashTransport(m)
		if reason != "" {
			return skip(reason)
		}
		if transport != nil {
			fields["transport"] = transport
		}
	case "hysteria2", "hy2":
		kind = "hysteria2"
		password := clashString(m, "password")
		if password == "" {
			password = clashString(m, "auth")
		}
		if password == "" {
			return skip("the Clash Hysteria2 server has no password")
		}
		fields["password"] = password
		first, ports, reason := clashPorts(m, false)
		if reason != "" {
			return skip(reason)
		}
		fields["server_port"] = first
		if len(ports) > 0 {
			fields["server_ports"] = stringListToAny(ports)
		}
		if obfs := strings.ToLower(clashString(m, "obfs")); obfs != "" && obfs != "none" {
			o := map[string]any{"type": obfs}
			if pass := m["obfs-password"]; pass != nil {
				if text, ok := pass.(string); ok {
					o["password"] = text
				}
			}
			fields["obfs"] = o
		}
		if up, why := clashBandwidth(m["up"]); why != "" {
			return skip(why)
		} else if up > 0 {
			fields["up_mbps"] = up
		}
		if down, why := clashBandwidth(m["down"]); why != "" {
			return skip(why)
		} else if down > 0 {
			fields["down_mbps"] = down
		}
		fields["tls"] = clashTLS(m, true)
	case "hysteria":
		kind = "hysteria"
		if proto := strings.ToLower(clashString(m, "protocol")); proto != "" && proto != "udp" {
			return skip("unsupported Hysteria transport protocol " + proto)
		}
		auth := clashString(m, "auth-str")
		if auth == "" {
			auth = clashString(m, "auth")
		}
		if auth != "" {
			fields["auth_str"] = auth
		}
		first, ports, reason := clashPorts(m, false)
		if reason != "" {
			return skip(reason)
		}
		fields["server_port"] = first
		if len(ports) > 0 {
			fields["server_ports"] = stringListToAny(ports)
		}
		if obfs := clashString(m, "obfs"); obfs != "" {
			fields["obfs"] = obfs
		}
		if up, why := clashBandwidth(m["up"]); why != "" {
			return skip(why)
		} else if up > 0 {
			fields["up_mbps"] = up
		}
		if down, why := clashBandwidth(m["down"]); why != "" {
			return skip(why)
		} else if down > 0 {
			fields["down_mbps"] = down
		}
		fields["tls"] = clashTLS(m, true)
	case "tuic":
		kind = "tuic"
		uuid := clashString(m, "uuid")
		password, _ := m["password"].(string)
		if uuid == "" || password == "" {
			return skip("the Clash TUIC server needs uuid and password")
		}
		fields["uuid"], fields["password"] = uuid, password
		if cc := clashString(m, "congestion-controller"); cc != "" {
			fields["congestion_control"] = cc
		}
		if mode := clashString(m, "udp-relay-mode"); mode != "" {
			fields["udp_relay_mode"] = mode
		}
		fields["tls"] = clashTLS(m, true)
	case "socks5", "socks":
		kind = "socks"
		if clashBool(m, "tls") {
			return skip("Clash socks5 with TLS is not supported by the sing-box socks outbound")
		}
		if u, ok := m["username"].(string); ok && u != "" {
			fields["username"] = u
			fields["password"], _ = m["password"].(string)
		}
	case "http", "https":
		kind = "http"
		if u, ok := m["username"].(string); ok && u != "" {
			fields["username"] = u
			fields["password"], _ = m["password"].(string)
		}
		if typ == "https" || clashBool(m, "tls") {
			tls := clashTLS(m, true)
			fields["tls"] = tls
		}
		if path := clashString(m, "path"); path != "" {
			fields["path"] = path
		}
		if headers := clashHeaders(m["headers"]); headers != nil {
			fields["headers"] = headers
		}
	case "anytls":
		kind = "anytls"
		password, ok := m["password"].(string)
		if !ok || password == "" {
			return skip("the Clash AnyTLS server has no password")
		}
		fields["password"] = password
		fields["tls"] = clashTLS(m, true)
	default:
		if optionName(typ) {
			return skip("unsupported Clash proxy type " + typ)
		}
		return skip("unsupported Clash proxy type")
	}
	server := convertSingBox(mustJSON(fields), kind, name, kinds, codec)
	server.Name = name
	return server
}

func stringListToAny(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func clashMieru(m map[string]any, serverHost string, name string, codec Codec) Server {
	username := clashString(m, "username")
	if username == "" {
		username = clashString(m, "user")
	}
	password, _ := m["password"].(string)
	if username == "" || password == "" {
		return Server{Name: name, Reason: "the Clash mieru server needs username and password"}
	}
	transport := strings.ToUpper(clashString(m, "transport"))
	if transport == "" {
		transport = "TCP"
	}
	if transport != "TCP" && transport != "UDP" {
		return Server{Name: name, Reason: "unsupported mieru transport of the Clash server"}
	}
	_, hyphenPorts, reason := clashPorts(m, true)
	if reason != "" {
		return Server{Name: name, Reason: reason}
	}
	ports := hyphenPorts
	if len(ports) == 0 {
		port, portReason := clashServerPort(m)
		if portReason != "" {
			return Server{Name: name, Reason: portReason}
		}
		ports = []string{strconv.Itoa(port)}
	}
	query := url.Values{}
	profile := clashString(m, "profile")
	if profile == "" {
		profile = "prohod"
	}
	query.Set("profile", profile)
	for _, port := range ports {
		query.Add("port", port)
		query.Add("protocol", transport)
	}
	if mtu, ok := clashInt(m["mtu"]); ok && mtu > 0 && mtu <= 65535 {
		query.Set("mtu", strconv.Itoa(mtu))
	}
	first := strings.SplitN(ports[0], "-", 2)[0]
	link := &url.URL{
		Scheme:   "mierus",
		User:     url.UserPassword(username, password),
		Host:     net.JoinHostPort(serverHost, first),
		RawQuery: query.Encode(),
		Fragment: name,
	}
	server := parseLink(link.String(), 1, codec.Decode)
	server.Name = name
	return server
}
