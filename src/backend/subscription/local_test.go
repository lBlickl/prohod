package subscription

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestValidateLocalPath(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{
		"/etc/prohod/sub.yaml",
		"/etc/prohod/nested/list.txt",
		"/etc/subscriptions/ss.json",
	} {
		require.NoError(t, ValidateLocalPath(ok), ok)
	}
	for _, bad := range []string{
		"", "/etc/shadow", "/etc/passwd", "/etc/prohod", "/etc/subscriptions",
		"/etc/prohod/../shadow", "/etc/prohod/./a", "/etc/prohod//a",
		"/etc/prohod/a\nb", "/etc/prohod/a\x00b", "etc/prohod/a", "relative.yaml",
		"/etc/subscriptionsx/a", "/tmp/list.txt", "/root/sub.yaml",
	} {
		require.Error(t, ValidateLocalPath(bad), bad)
	}
	require.True(t, IsLocalPath("/etc/prohod/a"))
	require.False(t, IsLocalPath("https://provider.example/sub"))
}

func TestLocalStampChanged(t *testing.T) {
	t.Parallel()
	base := LocalStamp{Exists: true, Size: 100, ModTime: 1000}
	require.False(t, LocalChanged(base, base))
	require.False(t, LocalChanged(LocalStamp{}, LocalStamp{}), "still missing: nothing to read")
	require.False(t, LocalChanged(base, LocalStamp{}), "file removed: never wipe working servers")
	require.True(t, LocalChanged(LocalStamp{}, base), "file appeared")
	require.True(t, LocalChanged(base, LocalStamp{Exists: true, Size: 101, ModTime: 1000}), "size changed")
	require.True(t, LocalChanged(base, LocalStamp{Exists: true, Size: 100, ModTime: 2000}), "mtime changed")
}

func TestReadLocalBoundsAndStat(t *testing.T) {
	// not parallel: overrides package variables localStat and localOpen
	origStat, origOpen := localStat, localOpen
	t.Cleanup(func() { localStat, localOpen = origStat, origOpen })

	dir := t.TempDir()
	file := filepath.Join(dir, "sub.txt")
	require.NoError(t, os.WriteFile(file, bytes.Repeat([]byte("x"), 4096), 0o600))
	info, err := origStat(file)
	require.NoError(t, err)
	mtime := time.Unix(12345, 0)
	require.NoError(t, os.Chtimes(file, mtime, mtime))

	localStat = func(name string) (os.FileInfo, error) { return origStat(file) }
	localOpen = func(name string) (*os.File, error) { return origOpen(file) }

	const address = "/etc/prohod/sub.txt"
	stamp, err := StatLocal(address)
	require.NoError(t, err)
	require.Equal(t, LocalStamp{Exists: true, Size: 4096, ModTime: info.ModTime().UnixNano()}, stamp)
	body, err := ReadLocal(address)
	require.NoError(t, err)
	require.Len(t, body, 4096)

	// a file over MaxBody is refused before reading its content into memory
	big := filepath.Join(dir, "big.txt")
	require.NoError(t, os.WriteFile(big, []byte("a"), 0o600))
	require.NoError(t, os.Truncate(big, MaxBody+1))
	f, err := origOpen(big)
	require.NoError(t, err)
	defer f.Close()
	bigInfo, err := f.Stat()
	require.NoError(t, err)
	require.EqualValues(t, MaxBody+1, bigInfo.Size())
	localOpen = func(name string) (*os.File, error) { return origOpen(big) }
	_, err = ReadLocal(address)
	require.Error(t, err)
	require.Equal(t, "toobig", err.(*Failure).Code)

	// missing file stamp is Exists false without error
	localStat = func(name string) (os.FileInfo, error) {
		return nil, &os.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	missing, err := StatLocal(address)
	require.NoError(t, err)
	require.False(t, missing.Exists)
}
