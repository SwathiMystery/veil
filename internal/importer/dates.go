package importer

import (
	"strconv"
	"strings"
	"time"
)

// DateColumn reports whether a column name suggests a date or time, which
// permits the unix timestamp forms in NormalizeDate.
func DateColumn(name string) bool {
	n := norm(name)
	for _, hint := range []string{"date", "time", "created", "updated", "modified", "revision", "lastused", "expires", "expiry", "birthday", "dob"} {
		if strings.Contains(n, hint) {
			return true
		}
	}
	return false
}

// textLayouts are tried in order on the trimmed cell. Numeric day and month
// orders are resolved separately in parseNumericDate.
var textLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04",
	"2006-01-02",
	"2006/01/02 15:04:05",
	"2006/01/02",
	"20060102",
	"January 2, 2006",
	"Jan 2, 2006",
	"January 2 2006",
	"Jan 2 2006",
	"2 January 2006",
	"2 Jan 2006",
	"02 January 2006",
	"02 Jan 2006",
	"Mon, 02 Jan 2006 15:04:05 -0700",
	"Mon Jan 2 15:04:05 2006",
	"Mon Jan _2 15:04:05 MST 2006",
	time.RFC1123,
	time.RFC1123Z,
	time.RFC822,
}

// NormalizeDate converts the common date spellings of CSV exports to
// YYYY-MM-DD (the custom field date format, section 6). It accepts ISO
// dates with or without a time, RFC 3339, slashed and dotted numeric dates
// (day first when the first number exceeds 12, else month first, the US
// order most exports use), long and short month names, and, when
// allowUnix is true, 10 digit unix seconds or 13 digit milliseconds. Years
// outside 1900 to 2100 are rejected. ok is false when the cell is not a
// date.
func NormalizeDate(cell string, allowUnix bool) (string, bool) {
	s := strings.TrimSpace(cell)
	if s == "" || len(s) > 40 {
		return "", false
	}
	if allowUnix && isDigits(s) && (len(s) == 10 || len(s) == 13) {
		n, err := strconv.ParseInt(s, 10, 64)
		if err == nil {
			var t time.Time
			if len(s) == 13 {
				t = time.UnixMilli(n).UTC()
			} else {
				t = time.Unix(n, 0).UTC()
			}
			return finish(t)
		}
	}
	for _, layout := range textLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return finish(t)
		}
	}
	if t, ok := parseNumericDate(s); ok {
		return finish(t)
	}
	return "", false
}

func finish(t time.Time) (string, bool) {
	y := t.Year()
	if y < 1900 || y > 2100 {
		return "", false
	}
	return t.Format("2006-01-02"), true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseNumericDate handles D/M/Y, M/D/Y and D.M.Y with 2 or 4 digit years
// and an optional trailing time, which is ignored.
func parseNumericDate(s string) (time.Time, bool) {
	if i := strings.IndexAny(s, " T"); i > 0 {
		s = s[:i]
	}
	sep := ""
	for _, c := range []string{"/", ".", "-"} {
		if strings.Count(s, c) == 2 {
			sep = c
			break
		}
	}
	if sep == "" {
		return time.Time{}, false
	}
	parts := strings.Split(s, sep)
	if len(parts) != 3 {
		return time.Time{}, false
	}
	nums := make([]int, 3)
	for i, p := range parts {
		if !isDigits(p) || len(p) == 0 || len(p) > 4 {
			return time.Time{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return time.Time{}, false
		}
		nums[i] = n
	}
	var y, m, d int
	switch {
	case len(parts[0]) == 4:
		// Y-M-D in an order the layouts did not catch (single digit parts).
		y, m, d = nums[0], nums[1], nums[2]
	case len(parts[2]) == 4 || len(parts[2]) == 2:
		y = nums[2]
		if len(parts[2]) == 2 {
			y += 2000
			if y > 2069 {
				y -= 100
			}
		}
		a, b := nums[0], nums[1]
		switch {
		case sep == ".":
			// Dotted dates are the European order.
			d, m = a, b
		case a > 12 && b <= 12:
			d, m = a, b
		case b > 12 && a <= 12:
			m, d = a, b
		default:
			m, d = a, b
		}
	default:
		return time.Time{}, false
	}
	if m < 1 || m > 12 || d < 1 || d > 31 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if t.Day() != d || int(t.Month()) != m {
		return time.Time{}, false
	}
	return t, true
}
