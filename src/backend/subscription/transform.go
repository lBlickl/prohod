package subscription

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/prohod/prohod/src/backend/model"
)

// Filter modes and bounds of the per-source filters and overrides (shared with model).
const (
	FilterModeAll     = model.FilterModeAll
	FilterModeInclude = model.FilterModeInclude
	FilterModeExclude = model.FilterModeExclude

	MaxFilterRegex    = model.MaxFilterRegex
	MaxFilterRegexLen = model.MaxFilterRegexLen
	MaxRenameRules    = model.MaxRenameRules
	MaxAffixRunes     = model.MaxAffixRunes
)

// TransformOptions are the filters, renames and overrides of one Source (model.TransformOptions
// holds the documented order of application and the rules).
type TransformOptions = model.TransformOptions

// Transform is a validated, compiled TransformOptions.
type Transform struct {
	opts     TransformOptions
	include  []*regexp.Regexp
	exclude  []*regexp.Regexp
	rename   []renameRule
	patch    map[string]any
	protocol map[string]bool
}

type renameRule struct {
	re   *regexp.Regexp
	repl string
}

// SplitRenameRule splits an override_rename item on its first " => " or "=>" (model.SplitRenameRule).
func SplitRenameRule(item string) (pattern string, replacement string, err error) {
	return model.SplitRenameRule(item)
}

// ValidateTransformOptions checks limits, modes, regular expressions and the patch JSON.
func ValidateTransformOptions(opts TransformOptions) error {
	return model.ValidateTransformOptions(opts)
}

// NewTransform validates and compiles the options; nil or inactive options give a Transform
// whose Active is false.
func NewTransform(opts TransformOptions) (*Transform, error) {
	if err := ValidateTransformOptions(opts); err != nil {
		return nil, err
	}
	t := &Transform{opts: opts}
	if opts.FilterMode == FilterModeInclude {
		for _, pattern := range opts.IncludeRegex {
			t.include = append(t.include, regexp.MustCompile(pattern))
		}
	}
	if opts.FilterMode == FilterModeExclude {
		for _, pattern := range opts.ExcludeRegex {
			t.exclude = append(t.exclude, regexp.MustCompile(pattern))
		}
	}
	for _, item := range opts.OverrideRename {
		pattern, repl, _ := SplitRenameRule(item)
		t.rename = append(t.rename, renameRule{regexp.MustCompile(pattern), repl})
	}
	if strings.TrimSpace(opts.OverridePatch) != "" {
		t.patch, _ = model.ParsePatch(opts.OverridePatch)
	}
	if len(opts.ExcludeProtocols) > 0 {
		t.protocol = make(map[string]bool, len(opts.ExcludeProtocols))
		for _, name := range opts.ExcludeProtocols {
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "" {
				t.protocol[excludeProtocolName(name)] = true
			}
		}
	}
	return t, nil
}

func excludeProtocolName(name string) string {
	switch name {
	case "ss":
		return "shadowsocks"
	case "hy2":
		return "hysteria2"
	case "socks5":
		return "socks"
	case "https":
		return "http"
	}
	return name
}

func (t *Transform) Active() bool {
	return t != nil && (t.opts.FilterMode == FilterModeInclude || t.opts.FilterMode == FilterModeExclude ||
		len(t.protocol) > 0 || t.opts.OverridePrefix != "" || t.opts.OverrideSuffix != "" ||
		len(t.rename) > 0 || len(t.patch) > 0)
}

// Key identifies the transform for a running subscription: a change of it re-reads the list.
func (t *Transform) Key() string {
	if t == nil || !t.Active() {
		return ""
	}
	content, _ := json.Marshal(t.opts)
	return string(content)
}

// DeepMerge merges patch into base (nested maps recursively, null deletes, everything else
// replaces) and returns base.
func DeepMerge(base map[string]any, patch map[string]any) map[string]any {
	if base == nil {
		base = make(map[string]any, len(patch))
	}
	for key, value := range patch {
		if value == nil {
			delete(base, key)
			continue
		}
		if pm, isMap := value.(map[string]any); isMap {
			bm, _ := base[key].(map[string]any)
			base[key] = DeepMerge(cloneMap(bm), pm)
			continue
		}
		base[key] = value
	}
	return base
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for key, value := range m {
		if child, isMap := value.(map[string]any); isMap {
			out[key] = cloneMap(child)
		} else if list, isList := value.([]any); isList {
			out[key] = append([]any(nil), list...)
		} else {
			out[key] = value
		}
	}
	return out
}

// Apply runs the transform over parsed servers. Servers already skipped for a decode error
// keep their reason unless a filter drops them; patch converts and re-decodes each patched
// outbound through the engine.
func (t *Transform) Apply(ctx context.Context, servers []Server, codec Codec) []Server {
	if !t.Active() {
		return servers
	}
	out := make([]Server, 0, len(servers))
	for index, server := range servers {
		if ctx != nil && index%32 == 0 && ctx.Err() != nil {
			return out
		}
		fields := map[string]any(nil)
		if server.outbound != nil {
			fields, _ = decodeTree(server.outbound)
		}
		if len(t.protocol) > 0 && fields != nil {
			kind, _ := fields["type"].(string)
			if t.protocol[excludeProtocolName(strings.ToLower(kind))] {
				continue
			}
		}
		name := server.Name
		if t.opts.FilterMode == FilterModeInclude && len(t.include) > 0 {
			if !matchesAny(t.include, name) {
				continue
			}
		}
		if t.opts.FilterMode == FilterModeExclude && len(t.exclude) > 0 && matchesAny(t.exclude, name) {
			continue
		}
		for _, rule := range t.rename {
			name = rule.re.ReplaceAllString(name, rule.repl)
		}
		name = cleanName(t.opts.OverridePrefix+name+t.opts.OverrideSuffix, index+1)
		if len(t.patch) > 0 && server.outbound != nil && fields != nil {
			kind, _ := fields["type"].(string)
			delete(fields, "tag")
			merged := DeepMerge(fields, cloneMap(t.patch))
			patched := patchedServer(merged, kind, name, codec)
			patched.Name = name
			out = append(out, patched)
			continue
		}
		server.Name = name
		server.Link = withFragment(server.Link, name)
		out = append(out, server)
	}
	return out
}

func matchesAny(regexes []*regexp.Regexp, name string) bool {
	for _, re := range regexes {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

func withFragment(link string, name string) string {
	if link == "" {
		return ""
	}
	if hash := strings.IndexByte(link, '#'); hash >= 0 {
		link = link[:hash]
	}
	if name == "" {
		return link
	}
	return link + "#" + url.PathEscape(name)
}

func patchedServer(merged map[string]any, kind string, name string, codec Codec) Server {
	if kind == "mieru" {
		return mieruOutboundLink(merged, name, codec)
	}
	if !singBoxTypes[kind] {
		return Server{Name: name, Reason: "override_patch is not supported for a " + kind + " outbound"}
	}
	return convertSingBox(mustJSON(merged), kind, name, nil, codec)
}

// mieruOutboundLink turns normalized MieruOutboundOptions back into a mierus:// link and
// parses it with the engine decoder, as convertSingBox does for the link schemes.
func mieruOutboundLink(fields map[string]any, name string, codec Codec) Server {
	clean := make(map[string]any, len(fields))
	for key, value := range fields {
		if key != "type" && key != "tag" {
			clean[key] = value
		}
	}
	normal, err := codec.Normalize("mieru", mustJSON(clean))
	if err != nil {
		return Server{Name: name, Reason: err.Error()}
	}
	var raw map[string]any
	if json.Unmarshal(normal, &raw) != nil {
		return Server{Name: name, Reason: "the mieru outbound cannot be read"}
	}
	ports := listOfText(raw["server_ports"])
	if len(ports) == 0 {
		if port, ok := numberAsInt(raw["server_port"]); ok && port > 0 {
			ports = []string{strconv.Itoa(port)}
		}
	}
	server, _ := raw["server"].(string)
	username, _ := raw["username"].(string)
	password, _ := raw["password"].(string)
	transport, _ := raw["transport"].(string)
	transport = strings.ToUpper(transport)
	if server == "" || username == "" || password == "" || len(ports) == 0 || (transport != "TCP" && transport != "UDP") {
		return Server{Name: name, Reason: "the mieru outbound has no server, login, port or transport after override_patch"}
	}
	query := url.Values{}
	query.Set("profile", name)
	for _, port := range ports {
		query.Add("port", strings.ReplaceAll(port, ":", "-"))
		query.Add("protocol", transport)
	}
	if mtu, ok := numberAsInt(raw["mtu"]); ok && mtu > 0 {
		query.Set("mtu", strconv.Itoa(mtu))
	}
	for _, pair := range [][2]string{{"multiplexing", "multiplexing"}, {"handshake_mode", "handshake-mode"}, {"traffic_pattern", "traffic-pattern"}} {
		if text, _ := raw[pair[0]].(string); text != "" {
			query.Set(pair[1], text)
		}
	}
	first := strings.SplitN(strings.ReplaceAll(ports[0], ":", "-"), "-", 2)[0]
	link := &url.URL{
		Scheme:   "mierus",
		User:     url.UserPassword(username, password),
		Host:     net.JoinHostPort(server, first),
		RawQuery: query.Encode(),
		Fragment: name,
	}
	parsed := parseLink(link.String(), 1, codec.Decode)
	parsed.Name = name
	return parsed
}

func listOfText(value any) []string {
	switch v := value.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, item := range v {
			if text, ok := item.(string); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	case json.Number:
		return []string{v.String()}
	}
	return nil
}

func numberAsInt(value any) (int, bool) {
	switch v := value.(type) {
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	case float64:
		return int(v), true
	case int:
		return v, true
	}
	return 0, false
}
