package subscription

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const transformLinks = `vless://c0ffee00-0000-4000-8000-000000000061@nl1.example.net:443?security=tls&sni=nl.example.net#NL%201
hy2://p@de1.example.net:443/#DE%201
ss://aes-256-gcm:passw@fr1.example.net:8388#FR%201
vless://c0ffee00-0000-4000-8000-000000000062@nl2.example.net:443?security=tls&sni=nl.example.net#NL%202
`

func TestTransformFiltersRenameAndIDStability(t *testing.T) {
	t.Parallel()
	base, err := ParseList(context.Background(), []byte(transformLinks), realCodec)
	require.NoError(t, err)
	require.Len(t, base.Servers, 4)

	// defaults are unchanged
	defTr, err := NewTransform(TransformOptions{})
	require.NoError(t, err)
	require.False(t, defTr.Active())
	unchanged, err := ParseList(context.Background(), []byte(transformLinks), realCodec, defTr)
	require.NoError(t, err)
	require.Equal(t, base.Servers, unchanged.Servers)

	// include mode filters on original names, then renames/prefix/suffix give final names
	tr, err := NewTransform(TransformOptions{
		FilterMode:     FilterModeInclude,
		IncludeRegex:   []string{`^NL `, `^DE `},
		ExcludeRegex:   []string{`NL 2`}, // not used in include mode
		OverrideRename: []string{`^NL (\d) => Holland $1`, `^Holland (\d) => Europa $1`},
		OverridePrefix: "🇪🇺 ",
		OverrideSuffix: " [fast]",
	})
	require.NoError(t, err)
	got, err := ParseList(context.Background(), []byte(transformLinks), realCodec, tr)
	require.NoError(t, err)
	require.Len(t, got.Servers, 3)
	require.Equal(t, "🇪🇺 Europa 1 [fast]", got.Servers[0].Name)
	require.Equal(t, "🇪🇺 DE 1 [fast]", got.Servers[1].Name)
	require.Equal(t, "🇪🇺 Europa 2 [fast]", got.Servers[2].Name)
	// tag fragment updated too, so Saved.Again keeps the final name
	again := Saved{Servers: append([]Server(nil), got.Servers...)}
	again.Again(realDecode)
	require.Equal(t, "🇪🇺 Europa 1 [fast]", again.Servers[0].Name)
	// rename alone leaves stable server identity (hash of outbound without tag)
	require.Equal(t, base.Servers[0].ID, got.Servers[0].ID, "rename must not change server ID")
	require.Equal(t, base.Servers[3].ID, got.Servers[2].ID)

	// exclude mode + exclude_protocols before regexes; $$ replacement literal dollar
	tr2, err := NewTransform(TransformOptions{
		FilterMode:       FilterModeExclude,
		ExcludeRegex:     []string{`NL`},
		ExcludeProtocols: []string{"hy2"},
		OverrideRename:   []string{`^(FR) (\d) => $1$2$$`},
	})
	require.NoError(t, err)
	got2, err := ParseList(context.Background(), []byte(transformLinks), realCodec, tr2)
	require.NoError(t, err)
	require.Len(t, got2.Servers, 1)
	require.Equal(t, "FR1$", got2.Servers[0].Name)

	// patch deep merge, null delete, array replace; ID changes on connection parameter patch
	patchTr, err := NewTransform(TransformOptions{
		FilterMode:    FilterModeInclude,
		IncludeRegex:  []string{`^NL 1$`},
		OverridePatch: `{"tls":{"insecure":true,"server_name":null},"flow":"xtls-rprx-vision"}`,
	})
	require.NoError(t, err)
	patched, err := ParseList(context.Background(), []byte(transformLinks), realCodec, patchTr)
	require.NoError(t, err)
	require.Len(t, patched.Servers, 1)
	require.True(t, patched.Servers[0].Usable(), patched.Servers[0].Reason)
	pm := outboundMap(t, patched.Servers[0])
	tlsMap := pm["tls"].(map[string]any)
	require.Equal(t, true, tlsMap["insecure"])
	_, hasSN := tlsMap["server_name"]
	require.False(t, hasSN, "null deletes a nested key")
	require.Equal(t, "xtls-rprx-vision", pm["flow"])
	require.NotEqual(t, base.Servers[0].ID, patched.Servers[0].ID, "parameter patch changes server ID")

	// a patch that breaks sing-box option types skips that server only
	badPatch, err := NewTransform(TransformOptions{
		FilterMode:    FilterModeInclude,
		IncludeRegex:  []string{`^NL 1$|^FR 1$`},
		OverridePatch: `{"tls":{"enabled":"not-a-boolean"}}`,
	})
	require.NoError(t, err)
	badPatched, err := ParseList(context.Background(), []byte(transformLinks), realCodec, badPatch)
	require.NoError(t, err)
	require.Len(t, badPatched.Servers, 2)
	for _, s := range badPatched.Servers {
		require.False(t, s.Usable())
		require.NotEmpty(t, s.Reason)
	}

	// filters that leave no server give a clear refusal and keep last-good semantics
	noneTr, err := NewTransform(TransformOptions{FilterMode: FilterModeInclude, IncludeRegex: []string{`nothingmatches`}})
	require.NoError(t, err)
	_, err = ParseList(context.Background(), []byte(transformLinks), realCodec, noneTr)
	require.Error(t, err)
	require.Equal(t, "filtered", err.(*Failure).Code)
}

func TestTransformValidationAndModelLoader(t *testing.T) {
	t.Parallel()
	for _, opts := range []TransformOptions{
		{FilterMode: "bogus"},
		{FilterMode: FilterModeInclude, IncludeRegex: []string{"["}},
		{IncludeRegex: make([]string, 17)},
		{OverridePrefix: strings.Repeat("x", 100), OverrideSuffix: strings.Repeat("y", 100)},
		{OverrideRename: []string{"no separator"}},
		{OverrideRename: []string{"[ => x"}},
		{OverridePatch: `[1,2]`},
		{OverridePatch: `{"type":"vless"}`},
		{OverridePatch: `{"detour":"other"}`},
		{OverridePatch: `{} {}`},
	} {
		_, err := NewTransform(opts)
		require.Error(t, err, "%+v", opts)
	}
	// non-object or nested type is allowed (nested type changes a map key inside options? no:
	// nested type e.g. transport type is a normal option value)
	okTr, err := NewTransform(TransformOptions{OverridePatch: `{"transport":{"type":"ws"}}`})
	require.NoError(t, err)
	require.True(t, okTr.Active())
}
