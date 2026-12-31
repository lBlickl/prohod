package model

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func tunnelTestKey(fill byte) string {
	raw := make([]byte, 32)
	for index := range raw {
		raw[index] = fill
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func wgConf(ifaceExtra, peerExtra string) string {
	key := tunnelTestKey(1)
	return "[Interface]\n" +
		"PrivateKey = " + key + "\n" +
		"Address = 10.0.0.2/32\n" +
		ifaceExtra +
		"\n[Peer]\n" +
		"PublicKey = " + key + "\n" +
		"Endpoint = 192.0.2.1:51820\n" +
		"AllowedIPs = 0.0.0.0/0\n" +
		peerExtra
}

func TestParseWireGuardConfStandard(t *testing.T) {
	key1 := tunnelTestKey(1)
	key2 := tunnelTestKey(2)
	key3 := tunnelTestKey(3)
	psk := tunnelTestKey(4)
	text := "\ufeff# a comment\r\n; another comment\r\n[Interface]\r\n" +
		"  PrivateKey = " + base64.RawStdEncoding.EncodeToString(mustDecodeB64(t, key1)) + "  \r\n" +
		"Address = 10.0.0.2, 2001:db8::2, 10.1.0.3/24, 10.0.0.2\r\n" +
		"MTU = 1380\r\nListenPort = 51821\r\nDNS = 1.1.1.1, 2606:4700:4700::1111\r\nTable = off\r\nFwMark = 0\r\n" +
		"\r\n[Peer]\r\nPublicKey = " + key2 + "\r\nPresharedKey = " + psk + "\r\n" +
		"Endpoint = [2001:db8::99]:51820\r\nAllowedIPs = 0.0.0.0/1, 2001:db8::/32\r\nPersistentKeepalive = 25\r\nReserved = 1, 2, 255\r\n" +
		"\r\n[Peer]\r\nPublicKey = " + key3 + "\r\nEndpoint = vpn.example.org:443\r\n\r\n"
	profile, err := ParseWireGuardConf(text)
	require.NoError(t, err)
	require.Equal(t, key1, profile.PrivateKey, "raw std base64 is normalized to padded base64")
	require.Equal(t, []string{"10.0.0.2/32", "2001:db8::2/128", "10.1.0.3/24"}, profile.Addresses)
	require.Equal(t, uint32(1380), profile.MTU)
	require.Equal(t, uint16(51821), profile.ListenPort)
	require.Nil(t, profile.Amnezia)
	require.Len(t, profile.Peers, 2)

	first := profile.Peers[0]
	require.Equal(t, "2001:db8::99", first.Address)
	require.Equal(t, uint16(51820), first.Port)
	require.Equal(t, key2, first.PublicKey)
	require.Equal(t, psk, first.PreSharedKey)
	require.Equal(t, []string{"0.0.0.0/1", "2001:db8::/32"}, first.AllowedIPs)
	require.Equal(t, uint32(25), first.Keepalive)
	require.Equal(t, []int{1, 2, 255}, first.Reserved)

	second := profile.Peers[1]
	require.Equal(t, "vpn.example.org", second.Address)
	require.Equal(t, uint16(443), second.Port)
	require.Equal(t, []string{"0.0.0.0/0"}, second.AllowedIPs, "AllowedIPs defaults to 0.0.0.0/0")
	require.Nil(t, second.Keepalive)
	require.Nil(t, second.Reserved)

	endpoint := profile.Endpoint("My tunnel", 2097152)
	require.Equal(t, "wireguard", endpoint["type"])
	require.Equal(t, "My tunnel", endpoint["tag"])
	require.Equal(t, false, endpoint["system"])
	require.Equal(t, uint32(2097152), endpoint["routing_mark"])
	require.NotContains(t, endpoint, "amnezia")
	require.NotContains(t, endpoint, "dns")
	raw, err := json.Marshal(endpoint)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	peersRaw, ok := decoded["peers"].([]any)
	require.True(t, ok)
	firstMap, ok := peersRaw[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []any{float64(1), float64(2), float64(255)}, firstMap["reserved"], "reserved marshals as numbers, not base64")
	require.Equal(t, float64(51820), firstMap["port"])
}

func TestParseAmneziaWGAllFields(t *testing.T) {
	key := tunnelTestKey(7)
	text := `[Interface]
PrivateKey = ` + key + `
Address = 10.8.0.2/32, 2001:db8::8/128
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 16
S3 = 17
S4 = 18
H1 = 100-200
H2 = 500
H3 = 1000-1000
H4 = 4294967295
I1 = <c 0102> <t 0x1234>
I2 = deadbeef
I3 = cafe
I4 = <b 0x00>
I5 = abcd
HeaderProtectionKey = ` + key + `
ContentPaddingAddition = 1-8
RekeyAfterTime = 90-100
RekeyTimeout = 5
RejectAfterTime = 180
KeepaliveTimeout = 20-30
MaxHandshakeAttempts = 18
RandomTrailers = true
DisableCookies = 1

[Peer]
PublicKey = ` + key + `
Endpoint = 203.0.113.7:51820
PersistentKeepalive = 15-25
`
	profile, err := ParseWireGuardConf(text)
	require.NoError(t, err)
	require.NotNil(t, profile.Amnezia)
	require.Equal(t, map[string]any{
		"jc": 4, "jmin": 40, "jmax": 70,
		"s1": 15, "s2": 16, "s3": 17, "s4": 18,
		"h1": "100-200", "h2": uint32(500), "h3": "1000-1000", "h4": uint32(4294967295),
		"i1": "<c 0102> <t 0x1234>", "i2": "deadbeef", "i3": "cafe", "i4": "<b 0x00>", "i5": "abcd",
		"header_protection_key":    key,
		"content_padding_addition": "1-8",
		"rekey_after_time":         "90-100",
		"rekey_timeout":            uint32(5),
		"reject_after_time":        uint32(180),
		"keepalive_timeout":        "20-30",
		"max_handshake_attempts":   uint32(18),
		"random_trailers":          true,
		"disable_cookies":          true,
	}, profile.Amnezia)
	require.Equal(t, "15-25", profile.Peers[0].Keepalive)
	endpoint := profile.Endpoint("awg", 0)
	require.Equal(t, "amneziawg", endpoint["type"])
	require.NotContains(t, endpoint, "routing_mark")

	oneProfile, err := ParseWireGuardConf(wgConf("Jc = 3\n", ""))
	require.NoError(t, err)
	require.Equal(t, "amneziawg", oneProfile.Endpoint("t", 0)["type"], "any Amnezia field selects amneziawg")

	caseInsensitive, err := ParseWireGuardConf(wgConf("jmin = 12\ns2 = 9\n", ""))
	require.NoError(t, err)
	require.Equal(t, 12, caseInsensitive.Amnezia["jmin"])
	require.Equal(t, 9, caseInsensitive.Amnezia["s2"])
}

func TestParseWireGuardConfErrors(t *testing.T) {
	key := tunnelTestKey(1)
	tooManyPeers := wgConf("", "")
	for index := 0; index < MaxTunnelPeers; index++ {
		tooManyPeers += "\n[Peer]\nPublicKey = " + key + "\nEndpoint = 1.2.3.4:51820\n"
	}

	cases := map[string]struct {
		text string
		want string
	}{
		"too large":            {strings.Repeat("a", MaxTunnelConfBytes+1), "larger"},
		"nul byte":             {wgConf("", "") + "\x00", "NUL"},
		"missing iface":        {"[Peer]\nPublicKey = " + key + "\nEndpoint = 1.2.3.4:1\n", "missing [Interface]"},
		"two iface":            {wgConf("", "") + "\n[Interface]\nPrivateKey = " + key, "more than once"},
		"no peer":              {"[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\n", "no [Peer]"},
		"unknown section":      {strings.Replace(wgConf("", ""), "[Peer]", "[InterfaceX]", 1), "unknown section"},
		"lowercase sect":       {strings.Replace(wgConf("", ""), "[Peer]", "[peer]", 1), "unknown section"},
		"malformed header":     {wgConf("", "") + "\n[Peer] trailing\n", "malformed section"},
		"outside section":      {"PrivateKey = " + key + "\n" + wgConf("", ""), "outside a section"},
		"no equals":            {wgConf("", "BrokenLine\n"), "Key = value"},
		"empty key":            {wgConf("", "= value\n"), "empty key"},
		"dup key iface":        {wgConf("PrivateKey = "+key+"\n", ""), "duplicate key PrivateKey"},
		"dup key amnezia case": {wgConf("jc = 1\nJC = 2\n", ""), "duplicate key Jc"},
		"dup key peer":         {wgConf("", "PublicKey = "+key+"\n"), "duplicate key PublicKey"},
		"bad private b64":      {strings.Replace(wgConf("", ""), key, "not-base64!", 1), "PrivateKey"},
		"missing private":      {strings.Replace(wgConf("", ""), "PrivateKey = "+key+"\n", "", 1), "PrivateKey is required"},
		"short key":            {strings.Replace(wgConf("", ""), key, base64.StdEncoding.EncodeToString(make([]byte, 31)), 1), "32 bytes"},
		"missing address":      {strings.Replace(wgConf("", ""), "Address = 10.0.0.2/32\n", "", 1), "Address"},
		"bad address":          {strings.Replace(wgConf("", ""), "10.0.0.2/32", "999.1.1.1/32", 1), "Address"},
		"bad cidr":             {strings.Replace(wgConf("", ""), "Address = 10.0.0.2/32", "Address = 10.0.0.2/33", 1), "Address"},
		"mtu low":              {wgConf("MTU = 1279\n", ""), "MTU"},
		"mtu high":             {wgConf("MTU = 65536\n", ""), "MTU"},
		"mtu text":             {wgConf("MTU = auto\n", ""), "MTU"},
		"listen zero":          {wgConf("ListenPort = 0\n", ""), "ListenPort"},
		"listen high":          {wgConf("ListenPort = 70000\n", ""), "ListenPort"},
		"fwmark nonzero":       {wgConf("FwMark = 0x10000\n", ""), "FwMark is not supported"},
		"fwmark bad":           {wgConf("FwMark = abc\n", ""), "FwMark"},
		"postup":               {wgConf("PostUp = ip link set up\n", ""), "hooks are not executed"},
		"predown":              {wgConf("PreDown = reboot\n", ""), "hooks are not executed"},
		"unknown iface":        {wgConf("PrivatKey = x\n", ""), "unknown key"},
		"jd unsupported":       {wgConf("Jd = 5\n", ""), "unknown key"},
		"jc range refused":     {wgConf("Jc = 1-5\n", ""), "whole number"},
		"h1 reversed":          {wgConf("H1 = 20-10\n", ""), "N <= M"},
		"h1 overflow":          {wgConf("H1 = 4294967296\n", ""), "uint32"},
		"i1 empty":             {wgConf("I1 = \n", ""), "must not be empty"},
		"i1 control":           {wgConf("I1 = ab\tcd\n", ""), "control character"},
		"i1 too long":          {wgConf("I1 = "+strings.Repeat("a", 4097)+"\n", ""), "longer than"},
		"bad header key":       {wgConf("HeaderProtectionKey = "+base64.StdEncoding.EncodeToString(make([]byte, 16))+"\n", ""), "32 bytes"},
		"bad bool":             {wgConf("RandomTrailers = maybe\n", ""), "1 or 0"},
		"peer missing pubkey":  {strings.Replace(wgConf("", ""), "PublicKey = "+key, "", 1), "PublicKey"},
		"peer bad psk":         {wgConf("", "PresharedKey = not-base64\n"), "PresharedKey"},
		"missing endpoint":     {strings.Replace(wgConf("", ""), "Endpoint = 192.0.2.1:51820\n", "", 1), "Endpoint"},
		"no port":              {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "192.0.2.1", 1), "host:port"},
		"unbracket ipv6":       {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "2001:db8::1:51820", 1), "host:port"},
		"port zero":            {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "192.0.2.1:0", 1), "port"},
		"port high":            {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "192.0.2.1:65536", 1), "port"},
		"empty host":           {strings.Replace(wgConf("", ""), "192.0.2.1:51820", ":51820", 1), "host:port"},
		"host space":           {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "bad host:51820", 1), "host"},
		"host bad label":       {strings.Replace(wgConf("", ""), "192.0.2.1:51820", "-bad.example:51820", 1), "host"},
		"allowed bad":          {strings.Replace(wgConf("", ""), "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.0.0.0/99", 1), "AllowedIPs"},
		"keepalive rev":        {wgConf("", "PersistentKeepalive = 25-15\n"), "PersistentKeepalive"},
		"keepalive neg":        {wgConf("", "PersistentKeepalive = -1\n"), "PersistentKeepalive"},
		"reserved count":       {wgConf("", "Reserved = 1, 2\n"), "three bytes"},
		"reserved range":       {wgConf("", "Reserved = 1, 2, 256\n"), "three bytes"},
		"peer unknown key":     {wgConf("", "PublicKye = 25\n"), "unknown key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseWireGuardConf(tc.text)
			require.Error(t, err, name)
			require.Contains(t, err.Error(), tc.want, "%s: %v", name, err)
		})
	}

	ok64, err := ParseWireGuardConf(tooManyPeers[:strings.LastIndex(tooManyPeers, "\n[Peer]")])
	require.NoError(t, err)
	require.Len(t, ok64.Peers, MaxTunnelPeers)
	_, err = ParseWireGuardConf(tooManyPeers)
	require.ErrorContains(t, err, "more than 64")
}

func TestValidateTunnelDetours(t *testing.T) {
	sources := []Source{
		{Name: "a", Type: "tunnel", TunnelConf: wgConf("", ""), TunnelDetour: "b"},
		{Name: "b", Type: "tunnel", TunnelConf: wgConf("", ""), TunnelDetour: "direct"},
		{Name: "plain", Type: "interface"},
	}
	require.Empty(t, ValidateTunnelDetours(sources))

	self := append([]Source{}, sources...)
	self[0].TunnelDetour = "a"
	errs := ValidateTunnelDetours(self)
	require.ErrorContains(t, errs["a"], "own source")

	cycle := append([]Source{}, sources...)
	cycle[0].TunnelDetour, cycle[1].TunnelDetour = "b", "a"
	errs = ValidateTunnelDetours(cycle)
	require.ErrorContains(t, errs["a"], "cycle")
	require.ErrorContains(t, errs["b"], "cycle")

	intoCycle := []Source{
		{Name: "a", Type: "tunnel", TunnelConf: wgConf("", ""), TunnelDetour: "b"},
		{Name: "b", Type: "tunnel", TunnelConf: wgConf("", ""), TunnelDetour: "a"},
		{Name: "c", Type: "tunnel", TunnelConf: wgConf("", ""), TunnelDetour: "a"},
	}
	errs = ValidateTunnelDetours(intoCycle)
	require.Error(t, errs["c"], "a chain into a cycle cannot be used")

	missing := append([]Source{}, sources...)
	missing[1].TunnelDetour = "gone"
	errs = ValidateTunnelDetours(missing)
	require.ErrorContains(t, errs["b"], "does not exist")
}

func TestSourceTunnelType(t *testing.T) {
	s := Source{Name: "t1", Type: "tunnel", TunnelConf: wgConf("", "")}
	require.True(t, s.Filled())
	require.Contains(t, SourceTypes, "tunnel")
	require.False(t, (&Source{Type: "tunnel"}).Filled())
	s.Label = "  Home WG "
	require.Equal(t, "Home WG", (&Config{Sources: []Source{s}}).Names().Source("t1"))
	require.Equal(t, "Tunnel", (&Source{Type: "tunnel"}).autoName())
}

func mustDecodeB64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(text)
	require.NoError(t, err)
	return raw
}
