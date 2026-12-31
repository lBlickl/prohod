package model

import (
	"sort"
	"strconv"
	"strings"
	"unicode"

	E "github.com/sagernet/sing/common/exceptions"
)

// PortRange is an inclusive range of destination ports, both ends 1..65535 (a single port
// has From == To).
type PortRange struct {
	From int
	To   int
}

// String is the UCI form: "443" for a single port, "8000-9000" for a range.
func (r PortRange) String() string {
	if r.From == r.To {
		return strconv.Itoa(r.From)
	}
	return strconv.Itoa(r.From) + "-" + strconv.Itoa(r.To)
}

// ColonString is the sing-box port_range item form: "443:443" or "8000:9000" (sing-box's
// NewPortRangeItem takes only ranges separated by a colon).
func (r PortRange) ColonString() string {
	return strconv.Itoa(r.From) + ":" + strconv.Itoa(r.To)
}

// PortRangeTexts writes ranges in their canonical UCI form.
func PortRangeTexts(ranges []PortRange) []string {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]string, len(ranges))
	for index, r := range ranges {
		out[index] = r.String()
	}
	return out
}

// NormalizePorts reads list items (each may also hold comma- or whitespace-separated
// entries) of single ports and ranges "8000-9000", checks bounds 1..65535 and start <= end,
// and returns sorted, merged ranges (overlapping and adjacent entries merge into one).
func NormalizePorts(items []string) ([]PortRange, error) {
	var ranges []PortRange
	for _, item := range items {
		for _, token := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			loText, hiText, isRange := strings.Cut(token, "-")
			if !isRange {
				hiText = loText
			}
			lo, loErr := strconv.Atoi(loText)
			hi, hiErr := strconv.Atoi(hiText)
			if loErr != nil || hiErr != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, E.New("invalid port or range \"", token, "\": expected 443 or 8000-9000 with ports 1..65535 and start <= end")
			}
			ranges = append(ranges, PortRange{From: lo, To: hi})
		}
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].From != ranges[j].From {
			return ranges[i].From < ranges[j].From
		}
		return ranges[i].To < ranges[j].To
	})
	merged := ranges[:1]
	for _, next := range ranges[1:] {
		last := &merged[len(merged)-1]
		if next.From <= last.To+1 {
			if next.To > last.To {
				last.To = next.To
			}
			continue
		}
		merged = append(merged, next)
	}
	return merged, nil
}

// PortRanges returns the normalized port ranges of a section.
func (s *Section) PortRanges() ([]PortRange, error) {
	return NormalizePorts(s.Ports)
}
