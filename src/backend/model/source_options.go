package model

import (
	"encoding/json"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	FilterModeAll     = "all"
	FilterModeInclude = "include"
	FilterModeExclude = "exclude"

	MaxFilterRegex    = 16
	MaxFilterRegexLen = 512
	MaxRenameRules    = 32
	MaxAffixRunes     = 128
)

// Local subscription directories: a local file path in url must be inside one of them.
const (
	LocalDirProhod = "/etc/prohod/"
	LocalDirSubs   = "/etc/subscriptions/"
)

// TransformOptions are the filters, renames and overrides of one Source, shared by model
// (validation) and subscription (application) so there is one set of rules.
//
// Order of application, after the individual servers are parsed and before Check and the
// plan's tags:
//  1. ExcludeProtocols drops outbound types (ss/hy2/https aliases are taken as their protocol).
//  2. FilterMode: "all" (default) applies no regex filter; "include" keeps names matching at
//     least one IncludeRegex (all names when none is set); "exclude" drops names matching any
//     ExcludeRegex. Names matched here are the provider's names.
//  3. OverrideRename rules run in order on the name: each item is "pattern => replacement"
//     (or "pattern=>replacement"); pattern is a Go RE2 regular expression and replacement is
//     Go's Expand replacement ($1 or ${name} for groups, $$ for a literal dollar).
//  4. OverridePrefix and OverrideSuffix are put around the name; cleanName then bounds it to
//     maxName characters as for every subscription name.
//  5. OverridePatch (a JSON object) is deep-merged into the outbound: maps merge recursively,
//     null deletes a key, scalars and arrays replace. Top-level "type" and "detour" are refused.
//
// Member rows filter afterwards in the plan on the final Name. The stable ID of a server is
// unchanged by a rename or affix (it hashes the outbound without tag).
type TransformOptions struct {
	FilterMode       string   `json:"filter_mode,omitempty"`
	IncludeRegex     []string `json:"include_regex,omitempty"`
	ExcludeRegex     []string `json:"exclude_regex,omitempty"`
	ExcludeProtocols []string `json:"exclude_protocols,omitempty"`
	OverridePrefix   string   `json:"override_prefix,omitempty"`
	OverrideSuffix   string   `json:"override_suffix,omitempty"`
	OverrideRename   []string `json:"override_rename,omitempty"`
	OverridePatch    string   `json:"override_patch,omitempty"`
}

// TransformOptions returns the transform options of a source.
func (s *Source) TransformOptions() TransformOptions {
	return TransformOptions{
		FilterMode:       s.FilterMode,
		IncludeRegex:     s.IncludeRegex,
		ExcludeRegex:     s.ExcludeRegex,
		ExcludeProtocols: s.ExcludeProtocols,
		OverridePrefix:   s.OverridePrefix,
		OverrideSuffix:   s.OverrideSuffix,
		OverrideRename:   s.OverrideRename,
		OverridePatch:    s.OverridePatch,
	}
}

// ValidateLocalPath checks the path of a local subscription: a clean absolute POSIX path
// inside LocalDirProhod or LocalDirSubs, without NUL or line breaks.
func ValidateLocalPath(address string) error {
	if address == "" || strings.ContainsAny(address, "\x00\n\r") {
		return E.New("the local subscription path is empty or has a line break")
	}
	if !strings.HasPrefix(address, "/") || path.Clean(address) != address {
		return E.New("the local subscription path is not a clean absolute path")
	}
	if !strings.HasPrefix(address, LocalDirProhod) && !strings.HasPrefix(address, LocalDirSubs) {
		return E.New("a local subscription file must be in /etc/prohod/ or /etc/subscriptions/")
	}
	return nil
}

// SplitRenameRule splits an override_rename item on its first " => " or "=>". One space
// adjacent to "=>" is treated as the separator and removed; the rest is kept as written.
func SplitRenameRule(item string) (pattern string, replacement string, err error) {
	at := strings.Index(item, "=>")
	if at < 0 {
		return "", "", E.New("an override_rename item is expected as pattern => replacement")
	}
	left := item[:at]
	if strings.HasSuffix(left, " ") {
		left = strings.TrimSuffix(left, " ")
	}
	right := item[at+2:]
	if strings.HasPrefix(right, " ") {
		right = right[1:]
	}
	if left == "" || strings.TrimSpace(left) != left {
		return "", "", E.New("an override_rename pattern is empty or padded with spaces")
	}
	return left, right, nil
}

// ValidateTransformOptions checks limits, modes, RE2 regular expressions and patch JSON.
func ValidateTransformOptions(opts TransformOptions) error {
	switch opts.FilterMode {
	case "", FilterModeAll, FilterModeInclude, FilterModeExclude:
	default:
		return E.New("filter_mode must be all, include or exclude")
	}
	checkRegexes := func(name string, list []string) error {
		if len(list) > MaxFilterRegex {
			return E.New(name, " has at most ", strconv.Itoa(MaxFilterRegex), " patterns")
		}
		for index, pattern := range list {
			if pattern == "" || len(pattern) > MaxFilterRegexLen {
				return E.New(name, " pattern ", strconv.Itoa(index+1), " is empty or longer than 512 bytes")
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return E.New(name, " pattern ", strconv.Itoa(index+1), " is not a valid regular expression")
			}
		}
		return nil
	}
	if err := checkRegexes("include_regex", opts.IncludeRegex); err != nil {
		return err
	}
	if err := checkRegexes("exclude_regex", opts.ExcludeRegex); err != nil {
		return err
	}
	if utf8.RuneCountInString(opts.OverridePrefix)+utf8.RuneCountInString(opts.OverrideSuffix) > MaxAffixRunes {
		return E.New("override_prefix and override_suffix together are longer than 128 characters")
	}
	if strings.ContainsAny(opts.OverridePrefix+opts.OverrideSuffix, "\x00\n\r") {
		return E.New("override_prefix or override_suffix contains a line break")
	}
	if len(opts.OverrideRename) > MaxRenameRules {
		return E.New("override_rename has at most ", strconv.Itoa(MaxRenameRules), " rules")
	}
	for index, item := range opts.OverrideRename {
		pattern, _, err := SplitRenameRule(item)
		if err != nil || len(pattern) > MaxFilterRegexLen {
			return E.New("override_rename rule ", strconv.Itoa(index+1), " is not a valid pattern => replacement")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return E.New("override_rename pattern ", strconv.Itoa(index+1), " is not a valid regular expression")
		}
	}
	if strings.TrimSpace(opts.OverridePatch) != "" {
		if _, err := ParsePatch(opts.OverridePatch); err != nil {
			return err
		}
	}
	return nil
}

// ParsePatch reads the override_patch JSON object, refusing top-level type and detour keys
// and trailing content. Numbers are kept as json.Number.
func ParsePatch(text string) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var patch map[string]any
	if err := decoder.Decode(&patch); err != nil || patch == nil {
		return nil, E.New("override_patch must be a JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, E.New("override_patch must be one JSON object")
	}
	if _, found := patch["type"]; found {
		return nil, E.New("override_patch must not contain the key type")
	}
	if _, found := patch["detour"]; found {
		return nil, E.New("override_patch must not contain the key detour")
	}
	return patch, nil
}
