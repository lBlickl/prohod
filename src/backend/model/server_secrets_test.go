package model

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

func TestApplyServerDefaultsIdempotent(t *testing.T) {
	rawPriv := bytes.Repeat([]byte{7}, 32)
	privB64 := base64.RawURLEncoding.EncodeToString(rawPriv)
	parsed, err := uci.Parse([]byte(`
config server 'r1'
	option protocol 'vless'
	option security 'reality'
	option vless_encryption 'xorpub'
config server 't1'
	option protocol 'trojan'
config server_client 'u3'
	option server 't1'
config server_client 'u1'
	option server 'r1'
	option name 'ivan'
config server_client 'u2'
	option server 'r1'
	option name 'custom.name'
	option uuid '11111111-2222-4333-8444-555555555555'
	option password 'user-password-keep'
`))
	require.NoError(t, err)
	dirty, err := applyServerDefaults(parsed, bytes.NewReader(bytes.Repeat([]byte{3}, 4096)))
	require.NoError(t, err)
	require.True(t, dirty)

	r1 := parsed.Section("r1")
	require.NotEmpty(t, r1.Get("reality_private_key"))
	require.Len(t, r1.Get("reality_short_id"), 8)
	u1 := parsed.Section("u1")
	require.NotEmpty(t, u1.Get("uuid"))
	require.NotEmpty(t, parsed.Section("u3").Get("password"))

	u2 := parsed.Section("u2")
	require.Equal(t, "user-password-keep", u2.Get("password"))
	require.Equal(t, "11111111-2222-4333-8444-555555555555", u2.Get("uuid"))

	// Private keys of the user are never rotated and public keys are derived from them.
	decPrivBefore, ok := VLESSDecryptionPrivateKey(parsed.Section("r1").Get("vless_decryption"))
	require.True(t, ok)
	parsed.Section("r1").Set("reality_private_key", privB64)
	parsed.Section("r1").Set("reality_short_id", "a1b2")
	_, err = applyServerDefaults(parsed, bytes.NewReader(bytes.Repeat([]byte{9}, 4096)))
	require.NoError(t, err)
	require.Equal(t, privB64, parsed.Section("r1").Get("reality_private_key"))
	require.Equal(t, "a1b2", parsed.Section("r1").Get("reality_short_id"))
	wantPub, err := RealityPublicFromPrivate(privB64)
	require.NoError(t, err)
	require.Equal(t, wantPub, parsed.Section("r1").Get("reality_public_key"))

	decPrivAfter, ok := VLESSDecryptionPrivateKey(parsed.Section("r1").Get("vless_decryption"))
	require.True(t, ok)
	require.Equal(t, decPrivBefore, decPrivAfter)

	snapshot := string(parsed.Format())
	dirty, err = applyServerDefaults(parsed, bytes.NewReader(bytes.Repeat([]byte{4}, 4096)))
	require.NoError(t, err)
	require.False(t, dirty, "second pass must report zero changes")
	require.Equal(t, snapshot, string(parsed.Format()))
}

func TestEnsureServerSecretsAndCertificates(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "prohod")
	certDir := filepath.Join(dir, "certs")
	content := `config settings 'settings'
	option config_version '2'

config server 'tls_srv'
	option protocol 'vless'
	option security 'tls'
	option enabled '0'
	option public_address '203.0.113.5'
	option tls_server_name 'vpn.example.com'

config server 'custom_srv'
	option protocol 'trojan'
	option security 'tls'
	option tls_certificate_path '/etc/ssl/custom.pem'
	option tls_key_path '/etc/ssl/custom.key'

config server_client 'c1'
	option server 'tls_srv'
`
	require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
	changed, err := EnsureServerSecrets(configFile, certDir)
	require.NoError(t, err)
	require.True(t, changed)

	parsed, err := uci.ReadFile(configFile)
	require.NoError(t, err)
	tlsSec := parsed.Section("tls_srv")
	require.NotEmpty(t, tlsSec.Get("tls_server_name"))
	require.NotEmpty(t, parsed.Section("c1").Get("uuid"))

	certFile := filepath.Join(certDir, "tls_srv", "cert.pem")
	keyFile := filepath.Join(certDir, "tls_srv", "key.pem")
	certPEM, err := os.ReadFile(certFile)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, "vpn.example.com", cert.Subject.CommonName)
	require.Contains(t, cert.DNSNames, "vpn.example.com")
	require.Contains(t, cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	require.True(t, cert.NotBefore.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)))
	require.True(t, cert.NotAfter.After(time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)))
	require.True(t, len(keyPEM) > 0)

	if runtime.GOOS != "windows" {
		for file, want := range map[string]os.FileMode{certFile: 0o644, keyFile: 0o600} {
			info, err := os.Stat(file)
			require.NoError(t, err)
			require.Equal(t, want, info.Mode().Perm(), file)
		}
		info, err := os.Stat(filepath.Join(certDir, "tls_srv"))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}
	// custom certificate paths never create generated files
	_, err = os.Stat(filepath.Join(certDir, "custom_srv"))
	require.True(t, os.IsNotExist(err))

	// Second pass: no UCI write, no cert regeneration.
	beforeBytes, err := os.ReadFile(configFile)
	require.NoError(t, err)
	changed, err = EnsureServerSecrets(configFile, certDir)
	require.NoError(t, err)
	require.False(t, changed)
	afterBytes, err := os.ReadFile(configFile)
	require.NoError(t, err)
	require.Equal(t, beforeBytes, afterBytes)
}
