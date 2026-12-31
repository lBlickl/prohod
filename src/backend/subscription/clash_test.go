package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const clashFixture = `
mixed-port: 7890
allow-lan: true
proxies:
  - name: SS Plain
    type: ss
    server: ss.example.net
    port: 8388
    cipher: aes-256-gcm
    password: ss-secret
  - name: SS Obfs
    type: ss
    server: obfs.example.net
    port: 8389
    cipher: chacha20-ietf-poly1305
    password: pass:word
    plugin: obfs-local
    plugin-opts:
      mode: http
      host: www.example.com
  - name: SS Bad Plugin
    type: ss
    server: badplug.example.net
    port: 8390
    cipher: aes-256-gcm
    password: p
    plugin: fancy-unobfs
    plugin-opts:
      obfs: http
  - name: SSR Unsupported
    type: ssr
    server: ssr.example.net
    port: 8388
    cipher: aes-256-cfb
    password: p
    protocol: auth_aes128_md5
    obfs: tls1.2_ticket_auth
  - name: VMess WS TLS
    type: vmess
    server: vm.example.net
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 2
    cipher: aes-128-gcm
    tls: true
    servername: cdn.example.net
    skip-cert-verify: true
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /ws/path
      headers:
        Host: host.example.net
  - name: Trojan gRPC
    type: trojan
    server: tr.example.net
    port: 443
    password: trojan-pass
    sni: tr-sni.example.net
    skip-cert-verify: false
    network: grpc
    grpc-opts:
      grpc-service-name: trojanService
  - name: VLESS Reality Vision
    type: vless
    server: vl.example.net
    port: 443
    uuid: c0ffee00-0000-4000-8000-000000000041
    flow: xtls-rprx-vision
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: jYM97hnBoGvH3Wyf0ExRqCn75nTpzcUVIVb0_q18RvY
      short-id: 0123abcd
  - name: VLESS Bad Flow Over WS
    type: vless
    server: vlws.example.net
    port: 443
    uuid: c0ffee00-0000-4000-8000-000000000042
    flow: xtls-rprx-vision
    network: ws
    tls: false
  - name: Hysteria2 Range
    type: hysteria2
    server: hy2.example.net
    ports: "20000-20010, 443"
    password: hy2-pass
    obfs: salamander
    obfs-password: obfs-pass
    sni: hy2.example.net
    skip-cert-verify: true
    up: "50 Mbps"
    down: 200
  - name: hy2 alias
    type: hy2
    server: hy2b.example.net
    port: 443
    password: hy2b-pass
  - name: Hysteria1
    type: hysteria
    server: hy1.example.net
    port: 8443
    auth-str: h1auth
    obfs: h1obfs
    protocol: udp
    up: 20
    down: 100
    sni: hy1.example.net
  - name: TUIC V5
    type: tuic
    server: tuic.example.net
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    password: tuic-pass
    congestion-controller: bbr
    udp-relay-mode: native
    alpn:
      - h3
    sni: tuic-sni.example.net
  - name: Socks5 Plain
    type: socks5
    server: socks.example.net
    port: 1080
    username: su
    password: sp
  - name: Socks5 TLS Skip
    type: socks5
    server: sockstls.example.net
    port: 1081
    tls: true
  - name: HTTP Plain
    type: http
    server: http.example.net
    port: 8080
    username: hu
    password: hp
  - name: HTTPS Secure
    type: https
    server: https.example.net
    port: 8443
    username: hu2
    password: hp2
  - name: AnyTLS One
    type: anytls
    server: any.example.net
    port: 443
    password: any-pass
    sni: any-sni.example.net
    skip-cert-verify: true
  - name: Mieru One
    type: mieru
    server: mieru.example.net
    port: 8443
    username: mu
    password: mp
    transport: TCP
  - name: Bad Network KCP
    type: vmess
    server: kcp.example.net
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: kcp
  - name: 🇩🇪 Германия 高速
    type: vless
    server: de.example.net
    port: 443
    uuid: c0ffee00-0000-4000-8000-000000000049
  - name: SS Plain
    type: ss
    server: other.example.net
    port: 8388
    cipher: aes-256-gcm
    password: other-secret
`

func outboundMap(t *testing.T, s Server) map[string]any {
	t.Helper()
	require.NotEmpty(t, s.outbound, s.Reason)
	m := map[string]any{}
	require.NoError(t, json.Unmarshal(s.outbound, &m))
	return m
}

func byServerName(servers []Server, name string) []Server {
	var out []Server
	for _, s := range servers {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func TestClashYAMLFormatsAndMappings(t *testing.T) {
	t.Parallel()
	list, err := ParseList(context.Background(), []byte(clashFixture), realCodec)
	require.NoError(t, err)
	require.Equal(t, FormatClash, list.Format)
	require.Equal(t, FormatText(FormatClash), "Clash YAML")

	// exact duplicate (SS Plain, ss.example.net) not present twice: two same-name entries with
	// different servers stay, numbered by the plan later
	dups := byServerName(list.Servers, "SS Plain")
	require.Len(t, dups, 2)

	wantUsable := []string{
		"SS Obfs", "VMess WS TLS", "Trojan gRPC", "VLESS Reality Vision", "Hysteria2 Range",
		"hy2 alias", "Hysteria1", "TUIC V5", "Socks5 Plain", "HTTP Plain", "HTTPS Secure",
		"AnyTLS One", "Mieru One", "🇩🇪 Германия 高速",
	}
	for _, name := range wantUsable {
		matches := byServerName(list.Servers, name)
		require.NotEmpty(t, matches, name)
		for _, s := range matches {
			require.True(t, s.Usable(), "%s: %s", name, s.Reason)
			require.Contains(t, s.Link, "#", name)
			require.NotEmpty(t, s.ID, name)
		}
	}

	wantSkipped := map[string]string{
		"SS Bad Plugin":          "plugin",
		"SSR Unsupported":        "ssr",
		"VLESS Bad Flow Over WS": "flow",
		"Socks5 TLS Skip":        "TLS",
		"Bad Network KCP":        "kcp",
	}
	for name, fragment := range wantSkipped {
		matches := byServerName(list.Servers, name)
		require.Len(t, matches, 1, name)
		require.False(t, matches[0].Usable(), name)
		require.Contains(t, strings.ToLower(matches[0].Reason), strings.ToLower(fragment), name)
		require.Empty(t, matches[0].Link, name)
	}

	ssObfs := outboundMap(t, byServerName(list.Servers, "SS Obfs")[0])
	require.Equal(t, "shadowsocks", ssObfs["type"])
	require.Equal(t, "obfs-local", ssObfs["plugin"])
	require.Equal(t, "obfs=http;obfs-host=www.example.com", ssObfs["plugin_opts"])

	vmess := outboundMap(t, byServerName(list.Servers, "VMess WS TLS")[0])
	require.Equal(t, "vmess", vmess["type"])
	require.Equal(t, float64(2), vmess["alter_id"])
	require.Equal(t, "aes-128-gcm", vmess["security"])
	tlsVM := vmess["tls"].(map[string]any)
	require.Equal(t, "cdn.example.net", tlsVM["server_name"])
	require.Equal(t, true, tlsVM["insecure"])
	trVM := vmess["transport"].(map[string]any)
	require.Equal(t, "ws", trVM["type"])
	require.Equal(t, "/ws/path", trVM["path"])

	trojan := outboundMap(t, byServerName(list.Servers, "Trojan gRPC")[0])
	require.Equal(t, "trojan", trojan["type"])
	require.Equal(t, true, trojan["tls"].(map[string]any)["enabled"])
	require.Equal(t, "tr-sni.example.net", trojan["tls"].(map[string]any)["server_name"])
	require.Equal(t, "grpc", trojan["transport"].(map[string]any)["type"])
	require.Equal(t, "trojanService", trojan["transport"].(map[string]any)["service_name"])

	vless := outboundMap(t, byServerName(list.Servers, "VLESS Reality Vision")[0])
	require.Equal(t, "vless", vless["type"])
	require.Equal(t, "xtls-rprx-vision", vless["flow"])
	tlsVL := vless["tls"].(map[string]any)
	reality := tlsVL["reality"].(map[string]any)
	require.Equal(t, "jYM97hnBoGvH3Wyf0ExRqCn75nTpzcUVIVb0_q18RvY", reality["public_key"])
	require.Equal(t, "0123abcd", reality["short_id"])
	require.Equal(t, "chrome", tlsVL["utls"].(map[string]any)["fingerprint"])

	hy2 := outboundMap(t, byServerName(list.Servers, "Hysteria2 Range")[0])
	require.Equal(t, "hysteria2", hy2["type"])
	require.Equal(t, float64(50), hy2["up_mbps"])
	require.Equal(t, float64(200), hy2["down_mbps"])
	require.Equal(t, "salamander", hy2["obfs"].(map[string]any)["type"])
	require.NotEmpty(t, hy2["server_ports"])

	h1 := outboundMap(t, byServerName(list.Servers, "Hysteria1")[0])
	require.Equal(t, "hysteria", h1["type"])
	require.Equal(t, "h1auth", h1["auth_str"])
	require.Equal(t, float64(20), h1["up_mbps"])

	tuic := outboundMap(t, byServerName(list.Servers, "TUIC V5")[0])
	require.Equal(t, "tuic", tuic["type"])
	require.Equal(t, "bbr", tuic["congestion_control"])
	require.Equal(t, "native", tuic["udp_relay_mode"])
	require.Equal(t, "tuic-sni.example.net", tuic["tls"].(map[string]any)["server_name"])

	anyOut := outboundMap(t, byServerName(list.Servers, "AnyTLS One")[0])
	require.Equal(t, "anytls", anyOut["type"])
	require.Equal(t, true, anyOut["tls"].(map[string]any)["insecure"])

	https := outboundMap(t, byServerName(list.Servers, "HTTPS Secure")[0])
	require.Equal(t, "http", https["type"])
	require.Equal(t, true, https["tls"].(map[string]any)["enabled"])

	mieru := outboundMap(t, byServerName(list.Servers, "Mieru One")[0])
	require.Equal(t, "mieru", mieru["type"])
	require.Equal(t, "mu", mieru["username"])
	require.True(t, strings.HasPrefix(byServerName(list.Servers, "Mieru One")[0].Link, "mierus://"))

	// base64-wrapped whole YAML parses identically
	encoded := base64.StdEncoding.EncodeToString([]byte(clashFixture))
	b64List, err := ParseList(context.Background(), []byte(encoded), realCodec)
	require.NoError(t, err)
	require.Equal(t, list.Servers, b64List.Servers)
}

func TestClashYAMLBadServersDoNotKillListOrLeakSecrets(t *testing.T) {
	t.Parallel()
	yaml := `proxies:
  - name: Good
    type: vless
    server: ok.example.net
    port: 443
    uuid: c0ffee00-0000-4000-8000-000000000050
  - name: BrokenSecretPassword
    type: ss
    server: ss.example.net
    port: 99999
    cipher: aes-256-gcm
    password: SECRETCANARY123
`
	list, err := ParseList(context.Background(), []byte(yaml), realCodec)
	require.NoError(t, err)
	require.Len(t, list.Servers, 2)
	require.True(t, list.Servers[0].Usable(), list.Servers[0].Reason)
	require.False(t, list.Servers[1].Usable())
	require.NotContains(t, list.Servers[1].Reason, "SECRETCANARY123")

	// every entry skipped -> still a list with reasons (Check / supervisor keep last good)
	allBad := `proxies:
  - name: BadOne
    type: ssr
    server: x.example
    port: 1
`
	list, err = ParseList(context.Background(), []byte(allBad), realCodec)
	require.NoError(t, err)
	require.Len(t, list.Servers, 1)
	require.False(t, list.Servers[0].Usable())

	// deep nesting beyond maxYAMLDepth is refused before decoding proxies
	deep := "proxies:\n  - name: deep\n    type: vless\n    extra: " + strings.Repeat("[", maxYAMLDepth+4) + strings.Repeat("]", maxYAMLDepth+4) + "\n"
	_, err = ParseList(context.Background(), []byte(deep), realCodec)
	require.Error(t, err)
	require.Equal(t, "clash", err.(*Failure).Code)

	// exponential alias expansion is bounded by the node visit budget (and never leaks its anchor text)
	var bomb strings.Builder
	bomb.WriteString("extra:\n  a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for level := 1; level <= 10; level++ {
		bomb.WriteString("  a" + strconv.Itoa(level) + ": &a" + strconv.Itoa(level) + " [")
		for i := 0; i < 20; i++ {
			if i > 0 {
				bomb.WriteByte(',')
			}
			bomb.WriteString(" *a" + strconv.Itoa(level-1))
		}
		bomb.WriteString("]\n")
	}
	bomb.WriteString("proxies:\n  - name: Good\n    type: ss\n    server: a.example\n    port: 443\n    cipher: aes-256-gcm\n    password: SECRETCANARY\n")
	_, err = ParseList(context.Background(), []byte(bomb.String()), realCodec)
	require.Error(t, err)
	require.Equal(t, "clash", err.(*Failure).Code)
	require.NotContains(t, err.Error(), "SECRETCANARY")
}
