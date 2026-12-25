package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// printJSON pretty prints the last API body (--json).
func (a *app) printJSON() error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(a.lastBody), "", "  "); err != nil {
		buf.Reset()
		buf.Write(a.lastBody)
	}
	buf.WriteByte('\n')
	_, err := a.stdout.Write(buf.Bytes())
	return err
}

// table writes a plain text table: upper case headers, two spaces between
// columns, no borders.
func table(w io.Writer, headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, r := range rows {
		for i := range r {
			r[i] = oneLine(r[i])
		}
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
}

// kv writes aligned "key: value" lines, skipping empty values when
// skipEmpty is set.
func kv(w io.Writer, pairs [][2]string, skipEmpty bool) {
	width := 0
	for _, p := range pairs {
		if (p[1] != "" || !skipEmpty) && len(p[0]) > width {
			width = len(p[0])
		}
	}
	for _, p := range pairs {
		if p[1] == "" && skipEmpty {
			continue
		}
		fmt.Fprintf(w, "%-*s  %s\n", width+1, p[0]+":", p[1])
	}
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

// obj is a decoded JSON object with typed accessors that never panic.
type obj map[string]any

func asObj(v any) obj {
	if m, ok := v.(map[string]any); ok {
		return obj(m)
	}
	return obj{}
}

func (o obj) str(key string) string {
	v, ok := o[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "yes"
		}
		return "no"
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			} else {
				b, _ := json.Marshal(e)
				parts = append(parts, string(b))
			}
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func (o obj) boolean(key string) bool {
	b, _ := o[key].(bool)
	return b
}

func (o obj) num(key string) int64 {
	f, _ := o[key].(float64)
	return int64(f)
}

func (o obj) obj(key string) obj { return asObj(o[key]) }

func (o obj) list(key string) []any {
	l, _ := o[key].([]any)
	return l
}

// when renders a unix second timestamp as local time, "" for 0 or missing.
func (o obj) when(key string) string {
	n := o.num(key)
	if n == 0 {
		return ""
	}
	return time.Unix(n, 0).Local().Format("2006-01-02 15:04")
}

// yesno renders a bool field.
func (o obj) yesno(key string) string {
	if _, ok := o[key]; !ok {
		return ""
	}
	if o.boolean(key) {
		return "yes"
	}
	return "no"
}

// dump writes every key of an object as key: value, nested objects
// flattened with a dot, for show commands without a hand written layout.
func dump(w io.Writer, o obj) {
	var pairs [][2]string
	flatten("", o, &pairs)
	kv(w, pairs, true)
}

func flatten(prefix string, o obj, out *[][2]string) {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		name := k
		if prefix != "" {
			name = prefix + "." + k
		}
		switch v := o[k].(type) {
		case map[string]any:
			flatten(name, obj(v), out)
		case []any:
			if len(v) > 0 {
				if _, isObj := v[0].(map[string]any); isObj {
					for i, e := range v {
						flatten(name+"["+strconv.Itoa(i)+"]", asObj(e), out)
					}
					continue
				}
			}
			*out = append(*out, [2]string{name, o.str(k)})
		default:
			*out = append(*out, [2]string{name, o.str(k)})
		}
	}
}

func sortStrings(s []string) { sort.Strings(s) }

// truncate shortens s for table cells.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}
