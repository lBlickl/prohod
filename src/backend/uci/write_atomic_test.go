package uci

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteAtomicModesAndNoTempLeft(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "svoboda")

	require.NoError(t, WriteAtomic(path, []byte("config settings 'settings'\n\toption a '1'\n"), 0o600))
	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// Replacing a file that had a wider mode sets the requested mode exactly.
	require.NoError(t, os.Chmod(path, 0o644))
	require.NoError(t, WriteAtomic(path, []byte("config settings 'settings'\n\toption a '2'\n"), 0o600))
	info, err = os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(got), "option a '2'")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "a temporary import file was left behind")

	// A failed write (parent component is a regular file) leaves no temporary file and the old file intact.
	require.Error(t, WriteAtomic(filepath.Join(path, "sub", "x"), []byte("x"), 0o600))
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestEditAndCopyTightenProhodMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "svoboda")
	require.NoError(t, os.WriteFile(path, []byte("config settings 'settings'\n\toption a '1'\n"), 0o644))
	changed, err := Edit(path, func(p *Package) error {
		p.Section("settings").Set("a", "2")
		return nil
	})
	require.NoError(t, err)
	require.True(t, changed)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	backup := path + ".pre-0.8.8"
	require.NoError(t, Copy(path, backup))
	binfo, err := os.Stat(backup)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), binfo.Mode().Perm())
}
