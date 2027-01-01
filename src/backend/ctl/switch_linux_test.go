//go:build linux

package ctl

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fakeInitScript(t *testing.T, dir string, name string) string {
	t.Helper()
	logFile := filepath.Join(dir, "calls.log")
	flag := filepath.Join(dir, name+".running")
	path := filepath.Join(dir, name)
	content := "#!/bin/sh\ncase \"$1\" in\nrunning) [ -f '" + flag + "' ] ;;\nstop) rm -f '" + flag + "'; echo '" + name + " stop' >> '" + logFile + "' ;;\nstart) touch '" + flag + "'; echo '" + name + " start' >> '" + logFile + "' ;;\ndisable) echo '" + name + " disable' >> '" + logFile + "' ;;\nesac\nexit 0\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o755))
	return path
}

func readFileOrEmpty(path string) []byte {
	b, _ := os.ReadFile(path)
	return b
}

func runSwitchScript(t *testing.T, script string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestSafeSwitchScriptTimerConfirmAndRollback(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "..", "svoboda", "files", "usr", "share", "svoboda", "safe-switch.sh"))
	require.NoError(t, err)
	require.FileExists(t, scriptPath)

	t.Run("confirm keeps prohod and timer does not revert", func(t *testing.T) {
		dir := t.TempDir()
		tachyonInit := fakeInitScript(t, dir, "tachyon")
		stateDir := filepath.Join(dir, "state")
		tachyonFlag := filepath.Join(dir, "tachyon.running")
		require.NoError(t, os.WriteFile(tachyonFlag, nil, 0o600))
		logFile := filepath.Join(dir, "calls.log")

		prohodBin := filepath.Join(dir, "prohod-bin")
		require.NoError(t, os.WriteFile(prohodBin, []byte("#!/bin/sh\nexit 0\n"), 0o755))
		prohodInit := filepath.Join(dir, "prohod-init")
		require.NoError(t, os.WriteFile(prohodInit, []byte("#!/bin/sh\nexit 0\n"), 0o755))

		env := []string{
			"PROHOD_SWITCH_DIR=" + stateDir,
			"TACHYON_INIT=" + tachyonInit,
			"TACHYON_CORE_INIT=" + filepath.Join(dir, "absent-core"),
			"PROHOD_BIN=" + prohodBin,
			"PROHOD_INIT=" + prohodInit,
		}
		out, runErr := runSwitchScript(t, scriptPath, env, "start", "2")
		require.NoError(t, runErr, out)
		require.NoFileExists(t, tachyonFlag, "tachyon must be stopped during the switch")

		_, runErr = runSwitchScript(t, scriptPath, env, "confirm")
		require.NoError(t, runErr)
		require.Eventually(t, func() bool {
			b, readErr := os.ReadFile(filepath.Join(stateDir, "service-switch.json"))
			if readErr != nil {
				return false
			}
			var st map[string]any
			return json.Unmarshal(b, &st) == nil && st["result"] == "confirmed" && st["active"] == false
		}, 2*time.Second, 50*time.Millisecond)

		time.Sleep(2500 * time.Millisecond)
		require.NoFileExists(t, tachyonFlag, "after confirm the timer must not bring Tachyon back")
		logData, err := os.ReadFile(logFile)
		require.NoError(t, err)
		require.Contains(t, string(logData), "tachyon disable")
	})

	t.Run("unconfirmed switch rolls back and restarts tachyon", func(t *testing.T) {
		dir := t.TempDir()
		tachyonInit := fakeInitScript(t, dir, "tachyon")
		stateDir := filepath.Join(dir, "state")
		tachyonFlag := filepath.Join(dir, "tachyon.running")
		require.NoError(t, os.WriteFile(tachyonFlag, nil, 0o600))

		prohodBin := filepath.Join(dir, "prohod-bin")
		require.NoError(t, os.WriteFile(prohodBin, []byte("#!/bin/sh\nexit 0\n"), 0o755))
		prohodInitLog := filepath.Join(dir, "prohod-stop.log")
		prohodInit := filepath.Join(dir, "prohod-init")
		require.NoError(t, os.WriteFile(prohodInit, []byte("#!/bin/sh\necho \"$1\" >> '"+prohodInitLog+"'\nexit 0\n"), 0o755))

		env := []string{
			"PROHOD_SWITCH_DIR=" + stateDir,
			"TACHYON_INIT=" + tachyonInit,
			"TACHYON_CORE_INIT=" + filepath.Join(dir, "absent-core"),
			"PROHOD_BIN=" + prohodBin,
			"PROHOD_INIT=" + prohodInit,
		}
		_, runErr := runSwitchScript(t, scriptPath, env, "start", "2")
		require.NoError(t, runErr)
		require.NoFileExists(t, tachyonFlag)

		deadline := time.Now().Add(6 * time.Second)
		var st map[string]any
		var lastJSON []byte
		for time.Now().Before(deadline) {
			lastJSON, _ = os.ReadFile(filepath.Join(stateDir, "service-switch.json"))
			st = nil
			if json.Unmarshal(lastJSON, &st) == nil && st["result"] == "rolled_back" && st["active"] == false {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if st == nil || st["result"] != "rolled_back" || st["active"] != false {
			files, _ := os.ReadDir(stateDir)
			dump := ""
			for _, f := range files {
				b, _ := os.ReadFile(filepath.Join(stateDir, f.Name()))
				dump += f.Name() + ": " + string(b) + "\n"
			}
			procs := ""
			pids, _ := filepath.Glob("/proc/[0-9]*/cmdline")
			for _, p := range pids {
				b, _ := os.ReadFile(p)
				if strings.Contains(string(b), "safe-switch") || strings.Contains(string(b), "sleep") {
					procs += p + " " + strings.ReplaceAll(string(b), "\x00", " ") + "\n"
				}
			}
			_, statErr := os.Stat(tachyonFlag)
			t.Fatalf("timer did not roll back; last state %s; dir:\n%s; prohod-init log:\n%s; processes:\n%s; tachyon flag exists: %v", lastJSON, dump, string(readFileOrEmpty(prohodInitLog)), procs, statErr == nil)
		}
		require.FileExists(t, tachyonFlag, "rollback must start Tachyon again")
		prohodLog, err := os.ReadFile(prohodInitLog)
		require.NoError(t, err)
		require.Contains(t, string(prohodLog), "stop")
	})

	t.Run("apply failure reverts immediately without timer", func(t *testing.T) {
		dir := t.TempDir()
		tachyonInit := fakeInitScript(t, dir, "tachyon")
		stateDir := filepath.Join(dir, "state")
		tachyonFlag := filepath.Join(dir, "tachyon.running")
		require.NoError(t, os.WriteFile(tachyonFlag, nil, 0o600))

		prohodBin := filepath.Join(dir, "prohod-bin")
		require.NoError(t, os.WriteFile(prohodBin, []byte("#!/bin/sh\nexit 1\n"), 0o755))
		prohodInit := filepath.Join(dir, "prohod-init")
		require.NoError(t, os.WriteFile(prohodInit, []byte("#!/bin/sh\nexit 0\n"), 0o755))

		env := []string{
			"PROHOD_SWITCH_DIR=" + stateDir,
			"TACHYON_INIT=" + tachyonInit,
			"TACHYON_CORE_INIT=" + filepath.Join(dir, "absent-core"),
			"PROHOD_BIN=" + prohodBin,
			"PROHOD_INIT=" + prohodInit,
		}
		_, runErr := runSwitchScript(t, scriptPath, env, "start", "30")
		require.Error(t, runErr, "script must fail when prohod reload fails")
		require.FileExists(t, tachyonFlag, "tachyon must already be restored on failed apply")
		b, err := os.ReadFile(filepath.Join(stateDir, "service-switch.json"))
		require.NoError(t, err)
		require.Contains(t, string(b), `"result":"failed"`)
	})
}
