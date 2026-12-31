package subscription

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/prohod/prohod/src/backend/model"
)

// Directories a local subscription file may be read from (model's shared bounds).
const (
	LocalDirProhod = model.LocalDirProhod
	LocalDirSubs   = model.LocalDirSubs
)

// IsLocalPath tells that a subscription address names a file on the router rather than an
// HTTP(S) address: it starts with "/".
func IsLocalPath(address string) bool {
	return strings.HasPrefix(address, "/")
}

// ValidateLocalPath checks the address of a local subscription (model.ValidateLocalPath).
func ValidateLocalPath(address string) error {
	if err := model.ValidateLocalPath(address); err != nil {
		return fail("address", true, err.Error())
	}
	return nil
}

// localStat and localOpen are variables so tests can point them at a temporary directory.
var (
	localStat = os.Stat
	localOpen = os.Open
)

// StatLocal describes a local subscription file for change detection (LocalChanged), after
// checking its path. A missing file has Exists false and no error.
func StatLocal(address string) (LocalStamp, error) {
	if err := ValidateLocalPath(address); err != nil {
		return LocalStamp{}, err
	}
	info, err := localStat(address)
	if errors.Is(err, fs.ErrNotExist) {
		return LocalStamp{}, nil
	}
	if err != nil {
		return LocalStamp{}, fail("local-file", false, "the local subscription file cannot be read")
	}
	if !info.Mode().IsRegular() {
		return LocalStamp{}, fail("local-file", true, "the local subscription path is not a regular file")
	}
	return LocalStamp{Exists: true, Size: info.Size(), ModTime: info.ModTime().UnixNano()}, nil
}

// LocalStamp is what StatLocal knows of a local file: a change of its size or modification
// time, or its appearance, is a change of the list. Disappearing is not a change to download:
// the servers already in use stay until a readable file comes.
type LocalStamp struct {
	Exists  bool
	Size    int64
	ModTime int64
}

// LocalChanged tells whether a tick should read the local file again.
func LocalChanged(before LocalStamp, now LocalStamp) bool {
	if !now.Exists {
		return false
	}
	return !before.Exists || before.Size != now.Size || before.ModTime != now.ModTime
}

// ReadLocal reads a local subscription file bounded by MaxBody: its size is checked before
// reading, only a regular file is opened, and the body is still read through a limit reader.
func ReadLocal(address string) ([]byte, error) {
	if err := ValidateLocalPath(address); err != nil {
		return nil, err
	}
	file, err := localOpen(address)
	if err != nil {
		return nil, fail("local-file", false, "the local subscription file cannot be read")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fail("local-file", false, "the local subscription file is not a regular file")
	}
	if info.Size() > MaxBody {
		return nil, tooBig()
	}
	body, err := io.ReadAll(io.LimitReader(file, MaxBody+1))
	if err != nil {
		return nil, fail("local-file", false, "the local subscription file cannot be read")
	}
	if len(body) > MaxBody {
		return nil, tooBig()
	}
	return body, nil
}

func tooBig() *Failure {
	mib := strconv.Itoa(MaxBody >> 20)
	return fail("toobig", true, "the list is larger than "+mib+" MiB", mib)
}
