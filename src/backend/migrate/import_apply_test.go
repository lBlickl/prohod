package migrate_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/migrate"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

const forkopFixture = `config settings 'settings'
	option config_version '2.0.0'
	list dns_server 'udp://1.1.1.1:5353'
	list dns_server 'https://dns.example/dns-query'
	list dns_server 'quic://1.1.1.1'

config section 'main'
	option label 'Main VPN'
	option enabled '1'
	option action 'connection'
	option destinations 'example.com, 1.2.3.0/24
sub.example.org'
	list community_lists 'youtube'
	list community_lists 'ru_blocked_all'
	list ports '443'
	list ports '8000-8005'
	list ports '99999'
	option dns_detour_section 'bypass'

config section 'bypass'
	option action 'bypass'
	option destinations 'direct.example.com'

config section 'blocked'
	option action 'block'
	option destinations 'ads.example.com'

config section 'dnsonly'
	option action 'dns'
	option destinations 'resolver.example.com 5.6.7.8'
	list dns_server 'tls://dns.example'
	option dns_detour_section 'main'

config connection_link 'l1'
	option section 'main'
	option uri 'vless://u@1.1.1.1:443#A'

config subscription_url 'sub1'
	option section 'main'
	option url 'https://sub.example/list'
	option subscription_update_interval '2h'
	option server_filter_mode 'include'
	list include_regex '^NL'
	list include_regex '['

config section_interface 'if1'
	option section 'main'
	option name 'tun0'

config urltest 'ut1'
	option section 'main'
	option name 'auto'

config server 'srv1'
	option protocol 'vless'
	option listen_port '8443'
`

func realModelValidator(pkg *uci.Package) error {
	_, err := model.Load(pkg)
	return err
}

func TestConvertForkopToProhodModel(t *testing.T) {
	t.Parallel()
	pkg, format, notes, err := migrate.ConvertAnyImport([]byte(forkopFixture), "auto")
	require.NoError(t, err)
	require.Equal(t, "forkop", format)
	require.NoError(t, realModelValidator(pkg))

	rules := pkg.SectionsOfType("section")
	require.Len(t, rules, 3)
	mainRule := pkg.SectionsOfType("section")[0]
	require.Equal(t, "Main VPN", mainRule.Get("label"))
	require.Contains(t, mainRule.Get("user_domains_text"), "example.com")
	require.Contains(t, mainRule.Get("user_subnets_text"), "1.2.3.0/24")
	require.NotEmpty(t, mainRule.List("ports"))
	require.Equal(t, []string{"youtube"}, mainRule.List("community_lists"))

	joined := strings.Join(notes, "\n")
	require.Contains(t, joined, "ru_blocked_all")
	require.Contains(t, joined, "URLTest")
	require.Contains(t, joined, "VPN server")

	sources := pkg.SectionsOfType("source")
	// links + one remote subscription + one interface; none for bypass/block
	require.Len(t, sources, 3)
	members := pkg.SectionsOfType("member")
	roles := map[string]string{}
	for _, m := range members {
		roles[m.Get("source")] = m.Get("section")
	}
	require.Contains(t, roles, "direct")
	require.Contains(t, roles, "block")

	dnsRules := pkg.SectionsOfType("dns_rule")
	require.Len(t, dnsRules, 1)
	// detour target on dns_rule points at the mapped rule UCI name, not Forkop's old name
	detour := dnsRules[0].Get("dns_detour_section")
	require.NotEmpty(t, detour)
	require.NotNil(t, pkg.Section(detour), "dns detour target exists in converted UCI")

	_, _, _, err = migrate.ConvertAnyImport([]byte(forkopFixture), "bogus")
	require.Error(t, err)
}

func writeTempSettings(t *testing.T, content string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc", "config")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := filepath.Join(dir, "svoboda")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

const initialProhodUCI = `config settings 'settings'
	option config_version '2'

config section 'oldrule'
	option label 'Original Rule'
	option enabled '1'
	list ports '443'
`

const importedProhodUCI = `config settings 'settings'
	option config_version '2'

config section 'newrule'
	option label 'Imported Rule'
	option enabled '1'
	list ports '8443'
`

func TestConfigImportPreviewWritesNothing(t *testing.T) {
	t.Parallel()
	path := writeTempSettings(t, initialProhodUCI)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	calls := 0
	res, err := migrate.ApplyImport(migrate.ImportApplyOptions{
		ConfigFile: path,
		Source:     "prohod",
		Apply:      false,
		ApplyFn:    func() (bool, string, error) { calls++; return true, "", nil },
	}, []byte(importedProhodUCI), realModelValidator)
	require.NoError(t, err)
	require.True(t, res.OK)
	require.False(t, res.Applied)
	require.Equal(t, 1, res.Rules)
	require.Equal(t, 1, res.PreviousRules)
	require.Equal(t, 0, calls)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(filepath.Dir(path)), "svoboda", "backups", "*.uci"))
	require.Empty(t, backups)
}

func TestConfigImportApplySuccessKeepsBackup(t *testing.T) {
	t.Parallel()
	path := writeTempSettings(t, initialProhodUCI)
	res, err := migrate.ApplyImport(migrate.ImportApplyOptions{
		ConfigFile: path,
		Source:     "prohod",
		Apply:      true,
		ApplyFn:    func() (bool, string, error) { return true, "applied ok", nil },
	}, []byte(importedProhodUCI), realModelValidator)
	require.NoError(t, err)
	require.True(t, res.OK, res.Message)
	require.True(t, res.Applied)
	require.NotEmpty(t, res.BackupFile)
	backup, err := os.ReadFile(res.BackupFile)
	require.NoError(t, err)
	require.Contains(t, string(backup), "Original Rule")
	now, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(now), "Imported Rule")
	require.NotContains(t, string(now), "Original Rule")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(res.BackupFile)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestConfigImportFailedApplyRollsBackAndReapplies(t *testing.T) {
	t.Parallel()
	path := writeTempSettings(t, initialProhodUCI)
	calls := 0
	res, err := migrate.ApplyImport(migrate.ImportApplyOptions{
		ConfigFile: path,
		Source:     "prohod",
		Apply:      true,
		ApplyFn: func() (bool, string, error) {
			calls++
			if calls == 1 {
				return false, "engine check refused config", nil
			}
			return true, "previous config running", nil
		},
	}, []byte(importedProhodUCI), realModelValidator)
	require.NoError(t, err)
	require.False(t, res.OK)
	require.False(t, res.Applied)
	require.True(t, res.RolledBack)
	require.True(t, res.RestoreApplied)
	require.Equal(t, 2, calls)
	now, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(now), "Original Rule")
	require.NotContains(t, string(now), "Imported Rule")
	backup, err := os.ReadFile(res.BackupFile)
	require.NoError(t, err)
	require.Contains(t, string(backup), "Original Rule")
}

func TestConfigImportApplyErrorAlsoRollsBack(t *testing.T) {
	t.Parallel()
	path := writeTempSettings(t, initialProhodUCI)
	calls := 0
	res, err := migrate.ApplyImport(migrate.ImportApplyOptions{
		ConfigFile: path,
		Source:     "forkop",
		Apply:      true,
		ApplyFn: func() (bool, string, error) {
			calls++
			if calls == 1 {
				return false, "", errors.New("daemon socket gone")
			}
			return true, "ok", nil
		},
	}, []byte(forkopFixture), realModelValidator)
	require.NoError(t, err)
	require.False(t, res.OK)
	require.True(t, res.RolledBack)
	require.True(t, res.RestoreApplied)
	require.Equal(t, 2, calls)
	now, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(now), "Original Rule")
}

func TestConfigImportInvalidInputNeverTouchesFile(t *testing.T) {
	t.Parallel()
	path := writeTempSettings(t, initialProhodUCI)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	calls := 0
	_, err = migrate.ApplyImport(migrate.ImportApplyOptions{
		ConfigFile: path,
		Apply:      true,
		ApplyFn:    func() (bool, string, error) { calls++; return true, "", nil },
	}, []byte("this is not UCI at all"), realModelValidator)
	require.Error(t, err)
	require.Equal(t, 0, calls)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
