package migrate_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/prohod/prohod/src/backend/migrate"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

const podkopSource07 = `# podkop settings of 0.7 with a comment that must not leak or move
config settings 'settings'
	option dns_type 'udp'
	option dns_server '8.8.8.8'
	option config_path '/tmp/sing-box/config.json'
	option guard '1'
	option cache_path '/usr/share/podkop/cache.db'
	option urltest_testing_url 'https://www.gstatic.com/generate_204'
	option urltest_check_interval '3m'

config section 'main'
	option connection_type 'proxy'
	option proxy_config_type 'url'
	option proxy_string 'socks5://user:secretpass@192.0.2.10:1080'
	list community_lists 'russia_inside'
`

func modelCheck(parsed *uci.Package) error {
	_, err := model.Load(parsed)
	return err
}

func TestImportPodkopFromLegacyLeavesSourceUntouched(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "podkop")
	dst := filepath.Join(dir, "prohod")
	original := []byte(podkopSource07)
	require.NoError(t, os.WriteFile(src, original, 0o644))
	before, err := os.Stat(src)
	require.NoError(t, err)

	res, err := migrate.ImportPodkop(src, dst, false, modelCheck)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.GreaterOrEqual(t, res.Rules, 1)
	require.NotEmpty(t, res.Notes)

	after, err := os.Stat(src)
	require.NoError(t, err)
	afterBytes, err := os.ReadFile(src)
	require.NoError(t, err)
	require.True(t, bytes.Equal(original, afterBytes), "the source file bytes changed")
	require.True(t, before.ModTime().Equal(after.ModTime()), "the source mtime changed")
	require.Equal(t, before.Mode(), after.Mode(), "the source mode changed")

	info, err := os.Stat(dst)
	require.NoError(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("imported settings mode is %v, want 0600", info.Mode().Perm())
	}
	parsed, err := uci.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, "2", parsed.Section("settings").Get("config_version"))
	require.Empty(t, parsed.Section("settings").Get("config_path"))
	require.Empty(t, parsed.Section("settings").Get("guard"))
	require.Equal(t, "/usr/share/prohod/cache.db", parsed.Section("settings").Get("cache_path"))
	require.Equal(t, "0.8.10", parsed.Section("settings").Get("urltest_defaults"))
	require.Empty(t, parsed.Section("settings").Get("urltest_testing_url"))
	loaded, err := model.Load(parsed)
	require.NoError(t, err)
	require.NotNil(t, loaded)
}

func TestImportPodkopRefusesExistingUnlessForced(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "old-podkop")
	dst := filepath.Join(dir, "prohod")
	require.NoError(t, os.WriteFile(src, []byte(podkopSource07), 0o644))
	existing := []byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n")
	require.NoError(t, os.WriteFile(dst, existing, 0o644))

	_, err := migrate.ImportPodkop(src, dst, false, modelCheck)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--force")
	after, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.True(t, bytes.Equal(existing, after), "existing destination was modified without force")

	// An empty existing destination needs no force.
	require.NoError(t, os.WriteFile(dst, []byte("\n"), 0o644))
	_, err = migrate.ImportPodkop(src, dst, false, modelCheck)
	require.NoError(t, err)

	// And once non-empty, force overwrites it and tightens a 0644 mode to 0600.
	require.NoError(t, os.Chmod(dst, 0o644))
	_, err = migrate.ImportPodkop(src, dst, true, modelCheck)
	require.NoError(t, err)
	info, err := os.Stat(dst)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestImportPodkopRejectsBadInputsWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(src, []byte(""), 0o644))
	_, err := migrate.ImportPodkop(src, dst, false, modelCheck)
	require.Error(t, err)
	_, statErr := os.Stat(dst)
	require.True(t, os.IsNotExist(statErr))

	require.NoError(t, os.WriteFile(src, []byte(podkopSource07), 0o644))
	_, err = migrate.ImportPodkop(src, src, true, modelCheck)
	require.Error(t, err)

	_, err = migrate.ImportPodkop(filepath.Join(dir, "missing"), dst, false, modelCheck)
	require.Error(t, err)
}

func TestConvertImportRejectsNonSettingsAndMovesLegacyCache(t *testing.T) {
	_, _, err := migrate.ConvertImport([]byte("config section 'main'\n"))
	require.Error(t, err)
	_, _, err = migrate.ConvertImport([]byte("config settings 'settings'\n\toption 'unclosed\n"))
	require.Error(t, err)
	_, _, err = migrate.ConvertImport([]byte("   \n"))
	require.Error(t, err)

	parsed, _, err := migrate.ConvertImport([]byte("config settings 'settings'\n\toption cache_path '/usr/share/podkop/cache.db'\n"))
	require.NoError(t, err)
	require.Equal(t, "/usr/share/prohod/cache.db", parsed.Section("settings").Get("cache_path"))
}
