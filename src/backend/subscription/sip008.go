package subscription

import (
	"encoding/json"
	"strconv"
	"strings"
)

// maxSubscriptionServers bounds the servers taken from a Clash or SIP008 document; the body
// limit (MaxBody) and the per-server budget bound it besides.
const maxSubscriptionServers = 4096

// SIP008 is the Shadowsocks SIP008 server list: either a JSON array of server objects or an
// object with a "servers" array. isSIP008 tells the object apart from Xray and sing-box
// configurations (those carry "outbounds", SIP008 carries "server" in each item).
func isSIP008(content []byte) bool {
	if !json.Valid(content) {
		return false
	}
	_, ok := sip008Items(content)
	return ok
}

func sip008Items(content []byte) ([]json.RawMessage, bool) {
	trimmed := strings.TrimSpace(string(content))
	if strings.HasPrefix(trimmed, "[") {
		var items []json.RawMessage
		if json.Unmarshal([]byte(trimmed), &items) != nil {
			return nil, false
		}
		if len(items) == 0 {
			return nil, true
		}
		for _, item := range items {
			obj := objectOf(item)
			if obj == nil || obj.raw("server") == nil || obj.raw("outbounds") != nil {
				return nil, false
			}
		}
		return items, true
	}
	obj := objectOf([]byte(trimmed))
	if obj == nil || obj.raw("servers") == nil || obj.raw("outbounds") != nil {
		return nil, false
	}
	serversRaw := obj.raw("servers")
	if len(serversRaw) == 0 || serversRaw[0] != '[' {
		return nil, true
	}
	var items []json.RawMessage
	if json.Unmarshal(serversRaw, &items) != nil {
		return nil, false
	}
	for _, item := range items {
		itemObj := objectOf(item)
		if itemObj == nil || itemObj.raw("server") == nil || itemObj.raw("outbounds") != nil {
			return nil, false
		}
	}
	return items, true
}

func readSIP008(reading *reading, content []byte, codec Codec) ([]Server, error) {
	items, _ := sip008Items(content)
	if len(items) > maxSubscriptionServers {
		items = items[:maxSubscriptionServers]
	}
	var servers []Server
	seen := make(map[string]bool)
	for index, raw := range items {
		if !reading.goes() {
			return nil, reading.failure
		}
		obj := objectOf(raw)
		name := sip008Name(obj, index+1)
		server := Server{Name: name}
		host := obj.text("server")
		port, portOK := sip008Port(obj.raw("server_port"))
		method := obj.text("method")
		hasPassword := obj.raw("password") != nil && obj.text("password") != ""
		switch {
		case strings.TrimSpace(host) == "" || strings.ContainsAny(host, " \t\r\n\x00"):
			server.Reason = "the SIP008 server has no server address"
		case !portOK:
			server.Reason = "the SIP008 server has no valid server_port"
		case method == "":
			server.Reason = "the SIP008 server has no method"
		case !hasPassword:
			server.Reason = "the SIP008 server has no password"
		default:
			fields := map[string]any{
				"type": "shadowsocks", "server": host, "server_port": port,
				"method": method, "password": obj.text("password"),
			}
			plugin := strings.TrimSpace(obj.text("plugin"))
			var optsValue any
			if optsRaw := obj.raw("plugin_opts"); len(optsRaw) > 0 {
				_ = json.Unmarshal(optsRaw, &optsValue)
			}
			if plugin != "" {
				pluginOpts, reason := mapSSPlugin(plugin, optsValue)
				if reason != "" {
					server.Reason = reason
				} else {
					fields["plugin"] = plugin
					if pluginOpts != "" {
						fields["plugin_opts"] = pluginOpts
					}
				}
			} else if optsValue != nil && optsValue != "" {
				server.Reason = "the SIP008 server has plugin_opts without a plugin"
			}
			if server.Reason == "" {
				converted := convertSingBox(mustJSON(fields), "shadowsocks", name, nil, codec)
				converted.Name = name
				server = converted
			}
		}
		if !reading.takes(&server) {
			return nil, reading.failure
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
	return servers, nil
}

func sip008Name(obj *object, number int) string {
	for _, key := range []string{"remarks", "name", "tag", "id"} {
		if obj.raw(key) != nil {
			if text, ok := scalarText(obj.raw(key)); ok {
				return cleanName(text, number)
			}
		}
	}
	return cleanName("", number)
}

func sip008Port(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	if raw[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(text))
		return n, err == nil && n >= 1 && n <= 65535
	}
	var n int
	if json.Unmarshal(raw, &n) != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

func scalarText(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return "", false
		}
		return s, true
	}
	var num json.Number
	if json.Unmarshal(raw, &num) == nil {
		return num.String(), true
	}
	return "", false
}
