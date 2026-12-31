package migrate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/prohod/prohod/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// ImportResult summarizes one import of another app's settings into Prohod.
type ImportResult struct {
	// Notes are the decisions of the format conversion and path moves, for the journal.
	Notes []string
	// Rules, Sources and Members count the sections of the converted settings.
	Rules   int
	Sources int
	Members int
}

// ConvertImport turns the contents of a UCI settings file of Podkop (0.7, podkop-exp 0.8, or
// a format 2 file) into Prohod format 2 entirely in memory. It applies the same pure parts of
// the install steps as Install (options gone, cache_path redirected to Prohod's own directories,
// format conversion, server check defaults) without touching the file system: no backup copy,
// no cache file moved, no source file edited. The notes are those of the conversion.
func ConvertImport(content []byte) (*uci.Package, []string, error) {
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, nil, E.New("the source settings are empty")
	}
	parsed, err := uci.Parse(content)
	if err != nil {
		return nil, nil, E.Cause(err, "parse the source settings")
	}
	settings := parsed.Section("settings")
	if settings == nil || settings.Type != "settings" {
		return nil, nil, E.New(`the source settings have no section "settings" of type settings`)
	}
	for _, name := range goneOptions {
		settings.Delete(name)
	}
	var notes []string
	if path := value(settings, "cache_path"); path != "" {
		if moved := CachePath(path); moved != path {
			settings.Set("cache_path", moved)
			notes = append(notes, "the cache file path was changed from "+path+" to "+moved+" (the old cache file is left in place)")
		}
	}
	notes = append(notes, Convert(parsed)...)
	settings = parsed.Section("settings")
	applyCheckDefaults(settings)
	settings.Set("config_version", Version)
	return parsed, notes, nil
}

// ImportPodkop imports the UCI settings at source into dest without modifying source in any
// way (not even its mode or mtime: the original file is left as the backup). The converted
// settings are validated by validate (the model reader) before anything is written, and
// dest is replaced atomically by a mode-0600 file. An existing non-empty dest is refused
// unless force is true. The returned notes explain the conversion and the backup location.
func ImportPodkop(source, dest string, force bool, validate func(*uci.Package) error) (*ImportResult, error) {
	if strings.TrimSpace(source) == "" || strings.TrimSpace(dest) == "" {
		return nil, E.New("source and destination settings paths must not be empty")
	}
	if filepath.Clean(source) == filepath.Clean(dest) {
		return nil, E.New("source and destination settings files are the same: ", source)
	}
	if info, err := os.Stat(dest); err == nil {
		if info.IsDir() {
			return nil, E.New("destination ", dest, " is a directory")
		}
		existing, err := os.ReadFile(dest)
		if err != nil {
			return nil, E.Cause(err, "read the existing destination settings")
		}
		if len(bytes.TrimSpace(existing)) > 0 && !force {
			return nil, E.New("the settings file ", dest, " already exists and is not empty: use --force to overwrite it (", source, " was not touched)")
		}
	} else if !os.IsNotExist(err) {
		return nil, E.Cause(err, "look at the destination settings")
	}

	content, err := os.ReadFile(source)
	if err != nil {
		return nil, E.Cause(err, "read the source settings")
	}
	parsed, notes, err := ConvertImport(content)
	if err != nil {
		return nil, err
	}
	if validate != nil {
		if err := validate(parsed); err != nil {
			return nil, E.Cause(err, "the imported settings were refused by the model")
		}
	}
	// Round-trip through Format/Parse once so what is written is exactly what uci export writes.
	formatted := parsed.Format()
	if err := uci.WriteAtomic(dest, formatted, 0o600); err != nil {
		return nil, E.Cause(err, "write the imported settings")
	}
	reread, err := uci.Parse(formatted)
	if err != nil {
		return nil, E.Cause(err, "read back the written settings")
	}
	return &ImportResult{
		Notes:   notes,
		Rules:   len(reread.SectionsOfType("section")),
		Sources: len(reread.SectionsOfType("source")),
		Members: len(reread.SectionsOfType("member")),
	}, nil
}
