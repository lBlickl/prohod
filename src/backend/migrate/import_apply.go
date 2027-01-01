package migrate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/prohod/prohod/src/backend/uci"
)

func timestampUTC() string { return time.Now().UTC().Format("20060102T150405Z") }

// MaxImportContentBytes caps one imported settings payload (1 MiB is far above real UCI files).
const MaxImportContentBytes = 1 << 20

// ImportApplyOptions configures a preview or an applied import. ConfigFile is explicit so
// tests and callers name the exact file; ApplyFn synchronously applies the running backend's
// settings and is nil only when Apply is false or SkipReload is true.
type ImportApplyOptions struct {
	ConfigFile string
	Source     string
	Apply      bool
	SkipReload bool
	ApplyFn    func() (ok bool, message string, err error)
}

// ImportApplyResult is the structured answer returned to the CLI and LuCI page. Errors that
// happen after settings were replaced are reported here with OK=false after rollback.
type ImportApplyResult struct {
	OK             bool     `json:"ok"`
	Applied        bool     `json:"applied"`
	RolledBack     bool     `json:"rolled_back,omitempty"`
	RestoreApplied bool     `json:"restore_applied,omitempty"`
	BackupFile     string   `json:"backup_file,omitempty"`
	Format         string   `json:"format"`
	Source         string   `json:"source"`
	Rules          int      `json:"rules"`
	Sources        int      `json:"sources"`
	Members        int      `json:"members"`
	DNSRules       int      `json:"dns_rules"`
	Servers        int      `json:"servers"`
	PreviousRules  int      `json:"previous_rules"`
	PreviousSource int      `json:"previous_sources"`
	Notes          []string `json:"notes,omitempty"`
	Message        string   `json:"message"`
}

var importApplyMu sync.Mutex

// PrepareImport converts and validates content entirely in memory.
func PrepareImport(content []byte, sourceHint string, validate func(*uci.Package) error) (*uci.Package, string, []string, error) {
	if len(content) == 0 || strings.TrimSpace(string(content)) == "" {
		return nil, "", nil, errors.New("import input is empty")
	}
	if len(content) > MaxImportContentBytes {
		return nil, "", nil, fmt.Errorf("import input is larger than %d bytes", MaxImportContentBytes)
	}
	pkg, format, notes, err := ConvertAnyImport(content, sourceHint)
	if err != nil {
		return nil, "", nil, err
	}
	if validate != nil {
		if err := validate(pkg); err != nil {
			return nil, "", nil, fmt.Errorf("imported settings refused by model validation: %w", err)
		}
	}
	return pkg, format, notes, nil
}

func importCounts(pkg *uci.Package) (rules, sources, members, dnsRules, servers int) {
	return len(pkg.SectionsOfType("section")), len(pkg.SectionsOfType("source")),
		len(pkg.SectionsOfType("member")), len(pkg.SectionsOfType("dns_rule")), len(pkg.SectionsOfType("server"))
}

func fillImportCounts(res *ImportApplyResult, pkg *uci.Package) {
	res.Rules, res.Sources, res.Members, res.DNSRules, res.Servers = importCounts(pkg)
}

func previousImportCounts(res *ImportApplyResult, formatted []byte) {
	if len(formatted) == 0 {
		return
	}
	parsed, err := uci.Parse(formatted)
	if err != nil {
		return
	}
	res.PreviousRules = len(parsed.SectionsOfType("section"))
	res.PreviousSource = len(parsed.SectionsOfType("source"))
}

func backupDirForConfig(configFile string) string {
	dir := filepath.Dir(configFile)
	if filepath.Base(dir) == "config" {
		return filepath.Join(filepath.Dir(dir), "svoboda", "backups")
	}
	return filepath.Join(dir, "prohod-backups")
}

func writeImportBackup(configFile string, content []byte) (string, error) {
	dir := backupDirForConfig(configFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(dir, ".import-backup-*.tmp")
	if err != nil {
		return "", err
	}
	tempName := temporary.Name()
	cleanup := func() {
		temporary.Close()
		os.Remove(tempName)
	}
	if _, err := temporary.Write(content); err != nil {
		cleanup()
		return "", err
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return "", err
	}
	if err := temporary.Close(); err != nil {
		os.Remove(tempName)
		return "", err
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		os.Remove(tempName)
		return "", err
	}
	name := fmt.Sprintf("prohod-%s-%s.uci", timestampUTC(), hex.EncodeToString(suffix[:]))
	finalPath := filepath.Join(dir, name)
	if err := os.Rename(tempName, finalPath); err != nil {
		os.Remove(tempName)
		return "", err
	}
	return finalPath, nil
}

func replaceSectionsFromPackage(parsed *uci.Package, replacement *uci.Package) error {
	fresh, err := uci.Parse(replacement.Format())
	if err != nil {
		return err
	}
	parsed.Sections = fresh.Sections
	return nil
}

func restoreFormattedSections(configFile string, formatted []byte) error {
	fresh, err := uci.Parse(formatted)
	if err != nil {
		return err
	}
	_, err = uci.Edit(configFile, func(parsed *uci.Package) error {
		parsed.Sections = fresh.Sections
		return nil
	})
	return err
}

// ApplyImport previews or applies an imported configuration. On apply it captures the
// previous settings inside the same uci.Edit transaction that replaces them, writes a
// mode-0600 backup copy, and calls ApplyFn synchronously. When ApplyFn reports failure or
// error it restores the previous settings file under uci.Edit and calls ApplyFn once more.
func ApplyImport(opts ImportApplyOptions, content []byte, validate func(*uci.Package) error) (*ImportApplyResult, error) {
	if strings.TrimSpace(opts.ConfigFile) == "" {
		return nil, errors.New("ConfigFile must not be empty")
	}
	pkg, format, notes, err := PrepareImport(content, opts.Source, validate)
	if err != nil {
		return nil, err
	}
	sourceLabel := strings.ToLower(strings.TrimSpace(opts.Source))
	if sourceLabel == "" || sourceLabel == "auto" {
		sourceLabel = format
	}

	res := &ImportApplyResult{Format: format, Source: sourceLabel, Notes: notes}
	fillImportCounts(res, pkg)

	if !opts.Apply {
		if current, readErr := uci.ReadFile(opts.ConfigFile); readErr == nil {
			res.PreviousRules = len(current.SectionsOfType("section"))
			res.PreviousSource = len(current.SectionsOfType("source"))
		}
		res.OK = true
		res.Applied = false
		res.Message = "preview only: settings were validated and not changed"
		return res, nil
	}

	importApplyMu.Lock()
	defer importApplyMu.Unlock()

	var previousFormat []byte
	if _, err := uci.Edit(opts.ConfigFile, func(parsed *uci.Package) error {
		previousFormat = parsed.Format()
		return replaceSectionsFromPackage(parsed, pkg)
	}); err != nil {
		return nil, fmt.Errorf("write imported settings under lock: %w", err)
	}
	previousImportCounts(res, previousFormat)

	backupPath, err := writeImportBackup(opts.ConfigFile, previousFormat)
	if err != nil {
		restoreErr := restoreFormattedSections(opts.ConfigFile, previousFormat)
		res.OK = false
		res.RolledBack = restoreErr == nil
		res.Message = "could not write the settings backup before applying (" + err.Error() + "); "
		if restoreErr == nil {
			res.Message += "the previous settings file was restored and nothing was applied"
		} else {
			res.Message += "restoring the previous settings file ALSO failed: " + restoreErr.Error()
		}
		return res, nil
	}
	res.BackupFile = backupPath

	if opts.SkipReload || opts.ApplyFn == nil {
		res.OK = true
		res.Applied = false
		res.Message = "settings imported and previous settings backed up; running backend apply was skipped"
		return res, nil
	}

	applyOK, applyMessage, applyErr := opts.ApplyFn()
	if applyErr == nil && applyOK {
		res.OK = true
		res.Applied = true
		res.Message = applyMessage
		if res.Message == "" {
			res.Message = "settings imported and applied"
		}
		return res, nil
	}

	reason := applyMessage
	if applyErr != nil {
		reason = applyErr.Error()
	}
	if reason == "" {
		reason = "the backend refused the imported configuration"
	}
	restoreErr := restoreFormattedSections(opts.ConfigFile, previousFormat)
	res.OK = false
	res.Applied = false
	res.RolledBack = restoreErr == nil
	res.Message = "imported settings were not applied (" + reason + "); "
	if restoreErr == nil {
		restoreOK, _, restoreApplyErr := opts.ApplyFn()
		res.RestoreApplied = restoreOK && restoreApplyErr == nil
		res.Message += "previous settings restored from the backup snapshot"
		if res.RestoreApplied {
			res.Message += " and re-applied"
		} else {
			res.Message += "; the previous settings are on disk but the running service could not be re-applied automatically — restart Prohod"
		}
	} else {
		res.Message += "automatic restore of the previous settings file FAILED: " + restoreErr.Error() + "; manual backup at " + backupPath
	}
	return res, nil
}
