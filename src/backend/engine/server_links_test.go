//go:build linux && prohod_servers && with_quic && with_utls && with_trusttunnel && with_mieru

package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/sagernet/sing-box/common/sharelink"
	"github.com/sagernet/sing-box/protocol/vless/encryption"
	"github.com/stretchr/testify/require"
)

// allServerVariantsUCI returns settings for every supported protocol, security and network
// variant, with distinct ports starting at 31001. Rule section "rule1" has a selector so
// routing_mode section can target a real outbound.
func allServerVariantsUCI() string {
	type row struct {
		name, proto, security, extra string
	}
	rows := []row{
		{"vless_r", "vless", "reality", "\toption flow 'xtls-rprx-vision'\n"},
		{"vless_t", "vless", "tls", ""},
		{"vless_en", "vless", "none", "\toption vless_encryption 'native'\n\toption flow 'xtls-rprx-vision'\n"},
		{"vless_ex", "vless", "none", "\toption vless_encryption 'xorpub'\n"},
		{"vless_er", "vless", "none", "\toption vless_encryption 'random'\n"},
		{"trojan_tls", "trojan", "tls", ""},
		{"trojan_r", "trojan", "reality", ""},
		{"ss_a", "shadowsocks", "none", "\toption method 'aes-128-gcm'\n"},
		{"ss_c", "shadowsocks", "none", "\toption method 'chacha20-ietf-poly1305'\n"},
		{"hy2", "hysteria2", "tls", ""},
		{"tuic", "tuic", "tls", ""},
		{"vmess_n", "vmess", "none", ""},
		{"vmess_t", "vmess", "tls", ""},
		{"anytls", "anytls", "tls", ""},
		{"mixed_a", "mixed", "none", ""},
		{"http_a", "http", "none", ""},
		{"socks_a", "socks", "none", ""},
		{"tt_tcp", "trusttunnel", "tls", "\toption network 'tcp'\n"},
		{"tt_udp", "trusttunnel", "tls", "\toption network 'udp'\n"},
		{"tt_both", "trusttunnel", "tls", "\toption network 'tcp_udp'\n"},
		{"mieru_tcp", "mieru", "none", "\toption transport 'TCP'\n"},
		{"mieru_udp", "mieru", "none", "\toption transport 'UDP'\n\toption mtu '1400'\n"},
	}
	var b strings.Builder
	b.WriteString("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '1.1.1.1'\n")
	b.WriteString(`
config source 'up1'
	option type 'links'
	list link 'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@up.example.org:443#Up'
config section 'rule1'
	option enabled '1'
	option user_domain_list_type 'dynamic'
	list user_domains 'example.com'
config member 'm1'
	option section 'rule1'
	option source 'up1'
`)
	for i, r := range rows {
		port := 31001 + i
		b.WriteString(fmt.Sprintf("config server '%s'\n\toption label 'Server %s'\n\toption protocol '%s'\n\toption listen_port '%d'\n\toption public_address 'vpn.example.com'\n", r.name, r.name, r.proto, port))
		if r.security != "" {
			b.WriteString("\toption security '" + r.security + "'\n")
		}
		b.WriteString(r.extra)
		b.WriteString(fmt.Sprintf("config server_client 'cl_%s'\n\toption server '%s'\n\toption name 'user_%d'\n", r.name, r.name, i))
	}
	for j, proto := range []string{"mixed", "http", "socks"} {
		b.WriteString(fmt.Sprintf("config server 'anon_%s'\n\toption protocol '%s'\n\toption security 'none'\n\toption listen_port '%d'\n\toption public_address 'vpn.example.com'\n\toption allow_anonymous '1'\n", proto, proto, 32001+j))
	}
	return b.String()
}

func loadPreparedServers(t *testing.T) (*model.Config, string) {
	t.Helper()
	root := t.TempDir()
	configFile := filepath.Join(root, "prohod")
	certDir := filepath.Join(root, "certs")
	require.NoError(t, os.WriteFile(configFile, []byte(allServerVariantsUCI()), 0o600))
	changed, err := model.EnsureServerSecrets(configFile, certDir)
	require.NoError(t, err)
	require.True(t, changed)
	parsed, err := uci.ReadFile(configFile)
	require.NoError(t, err)
	cfg, err := model.Load(parsed)
	require.NoError(t, err)
	for i := range cfg.Servers {
		cfg.Servers[i].CertDir = certDir
	}
	return cfg, certDir
}

func TestProhodServerLinksEngineRoundtrip(t *testing.T) {
	cfg, _ := loadPreparedServers(t)
	links := model.ServerLinks(cfg, nil)
	require.NotEmpty(t, links)
	byServer := make(map[string][]model.ServerLink)
	for _, item := range links {
		require.Empty(t, item.Error, item.ServerName+": "+item.Error)
		require.NotEmpty(t, item.URL)
		require.NotEmpty(t, item.OutboundJSON)
		require.NoError(t, CheckLink(item.URL, true), "link %s for %s: %s", item.Protocol, item.ServerName, item.URL)
		_, err := CheckOutbound([]byte(item.OutboundJSON), false)
		require.NoError(t, err, "outbound JSON of %s: %s", item.ServerName, item.OutboundJSON)
		byServer[item.ServerName] = append(byServer[item.ServerName], item)
	}
	for _, srv := range cfg.Servers {
		require.NotEmpty(t, byServer[srv.Name], srv.Name)
	}

	for _, name := range []string{"tt_tcp", "tt_udp", "tt_both"} {
		item := byServer[name][0]
		decoded, _, err := sharelink.Decode(item.URL)
		require.NoError(t, err)
		raw, err := json.Marshal(decoded)
		require.NoError(t, err)
		var out struct {
			Type     string `json:"type"`
			Username string `json:"username"`
			Password string `json:"password"`
			QUIC     bool   `json:"quic"`
			TLS      *struct {
				Enabled    bool   `json:"enabled"`
				Insecure   bool   `json:"insecure"`
				ServerName string `json:"server_name"`
			} `json:"tls"`
		}
		require.NoError(t, json.Unmarshal(raw, &out))
		require.Equal(t, "trusttunnel", out.Type)
		require.Equal(t, srvUsername(t, cfg, name), out.Username)
		require.NotEmpty(t, out.Password)
		require.Equal(t, name == "tt_udp", out.QUIC, name)
		require.NotNil(t, out.TLS)
		require.True(t, out.TLS.Enabled)
		require.True(t, out.TLS.Insecure, "self-signed certificate links must set skip verification in tt://")
	}

	for _, tc := range []struct {
		server string
		trans  string
	}{{"mieru_tcp", "TCP"}, {"mieru_udp", "UDP"}} {
		item := byServer[tc.server][0]
		decoded, _, err := sharelink.Decode(item.URL)
		require.NoError(t, err)
		raw, _ := json.Marshal(decoded)
		var out struct {
			Type       string `json:"type"`
			Username   string `json:"username"`
			Password   string `json:"password"`
			Transport  string `json:"transport"`
			ServerPort int    `json:"server_port"`
		}
		require.NoError(t, json.Unmarshal(raw, &out))
		require.Equal(t, "mieru", out.Type)
		require.Equal(t, tc.trans, out.Transport)
		require.NotEmpty(t, out.Username)
		require.NotEmpty(t, out.Password)
		require.Greater(t, out.ServerPort, 0)
	}

	// VLESS Encryption: server decryption and client encryption parse in the engine and
	// complete a live encryption handshake and round trip over net.Pipe (all three modes).
	for _, srv := range cfg.Servers {
		if srv.Protocol != "vless" || srv.VLESSEncryption == "none" {
			continue
		}
		srvInst, err := encryption.NewServer(srv.VLESSDecryption)
		require.NoError(t, err, srv.Name)
		defer srvInst.Close()

		require.Len(t, byServer[srv.Name], 1)
		var parsed struct {
			Encryption string `json:"encryption"`
		}
		raw, _, err := DecodeLink(byServer[srv.Name][0].URL)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &parsed))
		require.NotEmpty(t, parsed.Encryption)
		clInst, err := encryption.NewClient(parsed.Encryption)
		require.NoError(t, err, srv.Name)

		// loopback TCP, not net.Pipe: the server writes its post-handshake padding bytes to
		// the socket buffer while the client already stops reading the handshake header
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err, srv.Name)
		defer listener.Close()
		rawClient, err := net.DialTimeout("tcp4", listener.Addr().String(), 5*time.Second)
		require.NoError(t, err, srv.Name)
		defer rawClient.Close()
		rawServer, err := listener.Accept()
		require.NoError(t, err, srv.Name)
		defer rawServer.Close()
		deadline := time.Now().Add(15 * time.Second)
		_ = rawClient.SetDeadline(deadline)
		_ = rawServer.SetDeadline(deadline)

		type serverResult struct {
			conn *encryption.CommonConn
			err  error
		}
		srvCh := make(chan serverResult, 1)
		go func() {
			conn, err := srvInst.Handshake(rawServer, nil)
			srvCh <- serverResult{conn: conn, err: err}
		}()
		clientConn, err := clInst.Handshake(rawClient)
		require.NoError(t, err, srv.Name)
		sr := <-srvCh
		require.NoError(t, sr.err, srv.Name)
		defer clientConn.Close()
		defer sr.conn.Close()

		payload := []byte("ping")
		done := make(chan error, 1)
		go func() {
			_, err := clientConn.Write(payload)
			if err == nil {
				buf := make([]byte, len(payload))
				_, err = io.ReadFull(clientConn, buf)
				if err == nil && string(buf) != string(payload) {
					err = fmt.Errorf("echo mismatch")
				}
			}
			done <- err
		}()
		buf := make([]byte, len(payload))
		_, err = io.ReadFull(sr.conn, buf)
		require.NoError(t, err)
		require.Equal(t, payload, buf)
		_, err = sr.conn.Write(buf)
		require.NoError(t, err)
		require.NoError(t, <-done)
	}
}

func srvUsername(t *testing.T, cfg *model.Config, serverName string) string {
	t.Helper()
	for _, srv := range cfg.Servers {
		if srv.Name == serverName {
			for _, cl := range srv.Clients {
				if cl.Enabled {
					return cl.Username
				}
			}
		}
	}
	t.Fatal("no enabled client for server " + serverName)
	return ""
}

func TestProhodServerLinksIPv6Host(t *testing.T) {
	cfg, _ := loadPreparedServers(t)
	links := model.ServerLinks(cfg, map[string]string{"vless_r": "2001:db8::42", "tt_tcp": "198.51.100.9"})
	for _, item := range links {
		if item.ServerName == "vless_r" || item.ServerName == "tt_tcp" {
			require.Empty(t, item.Error)
			require.NotEmpty(t, item.URL)
			require.NoError(t, CheckLink(item.URL, true), item.URL)
		}
	}
}
