package intake

import (
	"cmp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func missing(v string) bool {
	switch strings.ToLower(v) {
	case "", "null", "none", "na", "nan", "n/a", "#n/a", "unknown",
		"-", "--", "—", "–", "未填写", "未提供", "无编号", "暂无", "未知", "无", "未分区":
		return true
	}
	return false
}

// Never trim, fold case, parse as a number or splice key components.
// Leading zeroes have meaning and partitions can share an order number.
func identifier(v string) bool {
	if len(v) > 512 || missing(v) {
		return false
	}
	separator := true
	for _, c := range v {
		switch {
		case c == '-' || c == '_':
			if separator {
				return false
			}
			separator = true
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', unicode.Is(unicode.Han, c):
			separator = false
		default:
			return false
		}
	}
	return !separator
}

type event struct {
	ordinal            uint64
	at                 time.Time
	stage, load, shift string
}

func compare(a, b event) int {
	if a.ordinal != b.ordinal {
		return cmp.Compare(a.ordinal, b.ordinal)
	}
	return a.at.Compare(b.at)
}

// Go accepts some extensions to RFC 3339, including sub-nanosecond
// truncation and out-of-range zone parts. Check the wire shape as well.
// A negative zero offset denotes unknown local offset in RFC 3339.
func instant(v string) (time.Time, bool) {
	if len(v) < 20 || len(v) > 35 || v[:4] == "0000" || v[13] != ':' {
		return time.Time{}, false
	}
	end := len(v) - 1
	if v[end] != 'Z' {
		end = len(v) - 6
		zone := v[end:]
		if zone == "-00:00" || zone[1:3] > "23" || zone[4:] > "59" {
			return time.Time{}, false
		}
	}
	if end != 19 && (end < 21 || end > 29 || v[19] != '.') {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(time.RFC3339, v, time.UTC)
	return t.UTC(), err == nil
}

// Only one representative of each adapter attachment bin is needed. Empty
// and zero are distinct. Conflicting bins must survive the projection so
// the original adapter can withhold that order's vote.
func loadBin(v string) (string, bool) {
	if v == "" {
		return "", true
	}
	n, err := strconv.ParseUint(v, 10, 32)
	switch {
	case len(v) > 8 || err != nil || n > 1_000_000:
		return "", false
	case n <= 4:
		return "0", true
	case n <= 12:
		return "8", true
	default:
		return "13", true
	}
}
