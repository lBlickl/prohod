package model

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prohod/prohod/src/backend/uci"
)

// EnsureServerSecrets fills missing VPN server keys and client credentials in the settings
// file at configFile with ONE uci.Edit batch, and creates missing self-signed certificates
// under certDir (DefaultServerCertDir when empty). Values already present are never
// replaced with fresh random ones. When nothing is missing it makes no uci.Edit call at
// all, so applying twice never rewrites the file or causes another reload.
func EnsureServerSecrets(configFile string, certDir string) (bool, error) {
	parsed, err := uci.ReadFile(configFile)
	if err != nil {
		return false, err
	}
	servers := parsed.SectionsOfType("server")
	if len(servers) == 0 {
		return false, nil
	}
	if certDir == "" {
		certDir = DefaultServerCertDir
	}
	// Ensure self-signed certificates before writing the settings that point at them.
	for _, sec := range servers {
		protocol := getOpt(sec, "protocol", "vless")
		security := getOpt(sec, "security", DefaultServerSecurity(protocol))
		if security != ServerSecurityTLS {
			continue
		}
		if strings.TrimSpace(sec.Get("tls_certificate_path")) != "" || strings.TrimSpace(sec.Get("tls_key_path")) != "" {
			continue
		}
		certFile := filepath.Join(certDir, sec.Name, "cert.pem")
		keyFile := filepath.Join(certDir, sec.Name, "key.pem")
		if regularNonEmpty(certFile) && regularNonEmpty(keyFile) {
			continue
		}
		if !serverSectionNameRE.MatchString(sec.Name) {
			return false, fmt.Errorf("server certificate directory name %q is unsafe", sec.Name)
		}
		serverName := getOpt(sec, "tls_server_name", defaultTLSServerName(security, cleanPublicAddress(sec.Get("public_address")), getOpt(sec, "reality_handshake_server", "www.microsoft.com")))
		publicAddress := cleanPublicAddress(sec.Get("public_address"))
		certPEM, keyPEM, err := generateSelfSignedPEM(serverName, publicAddress, rand.Reader)
		if err != nil {
			return false, err
		}
		dir := filepath.Join(certDir, sec.Name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return false, err
		}
		if err := uci.WriteAtomic(keyFile, keyPEM, 0o600); err != nil {
			return false, err
		}
		if err := uci.WriteAtomic(certFile, certPEM, 0o644); err != nil {
			return false, err
		}
	}

	// Pure in-memory dry run on the copy just read: when nothing would change, do not call
	// uci.Edit at all. When it would, apply inside uci.Edit under the file lock.
	dry, err := uci.Parse(parsed.Format())
	if err != nil {
		return false, err
	}
	dryDirty, err := applyServerDefaults(dry, rand.Reader)
	if err != nil || !dryDirty {
		return false, err
	}
	return uci.Edit(configFile, func(locked *uci.Package) error {
		_, err := applyServerDefaults(locked, rand.Reader)
		return err
	})
}

func regularNonEmpty(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

// applyServerDefaults fills only empty options of server and server_client sections of p.
// It touches no file and returns whether it changed p: a second call on p changes nothing
// and returns false.
func applyServerDefaults(p *uci.Package, r io.Reader) (bool, error) {
	changed := false
	setEmpty := func(sec *uci.Section, option, value string) {
		if value != "" && sec.Get(option) == "" {
			sec.Set(option, value)
			changed = true
		}
	}
	for _, sec := range p.SectionsOfType("server") {
		protocol := getOpt(sec, "protocol", "vless")
		security := getOpt(sec, "security", DefaultServerSecurity(protocol))

		if security == ServerSecurityReality {
			privText := sec.Get("reality_private_key")
			var priv []byte
			if privText == "" {
				priv, _ = newX25519Private(r)
				if priv == nil {
					return false, fmt.Errorf("cannot generate Reality key for server %s", sec.Name)
				}
			} else {
				decoded, err := base64.RawURLEncoding.DecodeString(privText)
				if err != nil || len(decoded) != 32 {
					return false, fmt.Errorf("server %s: reality_private_key is not base64url of 32 bytes", sec.Name)
				}
				priv = decoded
			}
			privText = base64.RawURLEncoding.EncodeToString(priv)
			setEmpty(sec, "reality_private_key", privText)
			key, err := ecdh.X25519().NewPrivateKey(priv)
			if err != nil {
				return false, err
			}
			pubText := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			if sec.Get("reality_public_key") != pubText {
				sec.Set("reality_public_key", pubText)
				changed = true
			}
			if sec.Get("reality_short_id") == "" {
				shortID, err := randomHex(r, 4)
				if err != nil {
					return false, err
				}
				setEmpty(sec, "reality_short_id", shortID)
			}
		}

		if protocol == "vless" {
			mode := getOpt(sec, "vless_encryption", "none")
			if mode != "none" && slicesContainsSimple(VLESSEncryptionModes, mode) {
				priv, ok := VLESSDecryptionPrivateKey(sec.Get("vless_decryption"))
				if !ok {
					priv, _ = newX25519Private(r)
					if priv == nil {
						return false, fmt.Errorf("cannot generate VLESS Encryption key for server %s", sec.Name)
					}
				}
				desiredDec := VLESSDecryptionFor(mode, priv)
				if sec.Get("vless_decryption") != desiredDec {
					sec.Set("vless_decryption", desiredDec)
					changed = true
				}
				key, err := ecdh.X25519().NewPrivateKey(priv)
				if err != nil {
					return false, err
				}
				desiredPub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
				if sec.Get("vless_encryption_public_key") != desiredPub {
					sec.Set("vless_encryption_public_key", desiredPub)
					changed = true
				}
			}
		}

		usesPassword := protocol != "vless" && protocol != "vmess"
		for _, row := range p.SectionsOfType("server_client") {
			if row.Get("server") != sec.Name {
				continue
			}
			if row.Get("name") == "" {
				name := row.Name
				if serverUsesUsername(protocol) && !serverUsernameRE.MatchString(name) {
					name = serverUsername(name, row.Name)
				}
				setEmpty(row, "name", name)
			}
			if serverUsesUUID(protocol) && row.Get("uuid") == "" {
				uuid, err := randomUUIDv4(r)
				if err != nil {
					return false, err
				}
				setEmpty(row, "uuid", uuid)
			}
			if usesPassword && row.Get("password") == "" {
				password, err := randomPassword(r)
				if err != nil {
					return false, err
				}
				setEmpty(row, "password", password)
			}
		}
	}
	return changed, nil
}

func slicesContainsSimple(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func newX25519Private(r io.Reader) ([]byte, error) {
	priv := make([]byte, 32)
	if _, err := io.ReadFull(r, priv); err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return key.Bytes(), nil
}

// RealityKeyPair generates an X25519 key pair in the base64url form of sing-box Reality.
func RealityKeyPair(r io.Reader) (privateKey string, publicKey string, err error) {
	key, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// RealityPublicFromPrivate derives the base64url public key of a Reality private key.
func RealityPublicFromPrivate(privateKey string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(privateKey)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("reality private key must be base64url of 32 bytes")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func randomHex(r io.Reader, bytesCount int) (string, error) {
	buf := make([]byte, bytesCount)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomUUIDv4(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomPassword(r io.Reader) (string, error) {
	b := make([]byte, 18)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func generateSelfSignedPEM(serverName string, publicAddress string, r io.Reader) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), r)
	if err != nil {
		return nil, nil, err
	}
	serialRaw := make([]byte, 16)
	if _, err := io.ReadFull(r, serialRaw); err != nil {
		return nil, nil, err
	}
	serial := new(big.Int).SetBytes(serialRaw)
	serial.SetBit(serial, 127, 0)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	notBefore := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: serverName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if parsedIP := net.ParseIP(serverName); parsedIP != nil {
		template.IPAddresses = append(template.IPAddresses, parsedIP)
	} else {
		template.DNSNames = append(template.DNSNames, serverName)
	}
	if parsedIP := net.ParseIP(publicAddress); parsedIP != nil {
		already := false
		for _, existing := range template.IPAddresses {
			if existing.Equal(parsedIP) {
				already = true
			}
		}
		if !already {
			template.IPAddresses = append(template.IPAddresses, parsedIP)
		}
	}
	der, err := x509.CreateCertificate(r, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// GenerateServerCertificatePEM returns a fresh self-signed ECDSA P-256 certificate and
// its PKCS#8 PEM key for tests and tools.
func GenerateServerCertificatePEM(serverName string, publicAddress string) (certPEM, keyPEM []byte, err error) {
	return generateSelfSignedPEM(serverName, publicAddress, rand.Reader)
}
