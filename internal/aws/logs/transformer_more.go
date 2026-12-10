package logs

import (
	"strings"
	"time"
)

// moveKeys moves each source key into the object named by target (under the same name). A missing
// source or target stops the chain; overwriteIfExists decides whether an existing key is replaced.
func moveKeys(d *doc, pc map[string]any) error {
	for _, e := range entries(pc) {
		src, dst := sval(e, "source", ""), sval(e, "target", "")
		for _, k := range []string{src, dst} {
			if _, ok := d.vals[k]; !ok {
				return invalidParam("No corresponding field. Field Name: '%s', Processor: 'MoveKeysProcessor'", k)
			}
		}
		target, ok := d.vals[dst].(*doc)
		if !ok {
			return invalidParam("No corresponding field. Field Name: '%s', Processor: 'MoveKeysProcessor'", dst)
		}
		if _, has := target.vals[src]; has && e["overwriteIfExists"] != true {
			continue
		}
		target.set(src, d.vals[src])
		d.del(src)
	}
	return nil
}

// listToMap turns the list at source into a map from each element's key to its value (the whole element
// when no valueKey). Without flatten a key holds the list of its values; with it, the first or last one.
func listToMap(d *doc, pc map[string]any) {
	list, ok := d.vals[sval(pc, "source", "")].([]any)
	if !ok {
		return
	}
	key, valueKey := sval(pc, "key", ""), sval(pc, "valueKey", "")
	out := newDoc()
	for _, el := range list {
		obj, ok := el.(*doc)
		if !ok {
			continue
		}
		k, ok := obj.vals[key].(string)
		if !ok {
			continue
		}
		var v any = obj
		if valueKey != "" {
			if v, ok = obj.vals[valueKey]; !ok {
				continue
			}
		}
		old, seen := out.vals[k]
		switch {
		case pc["flatten"] == true && (!seen || sval(pc, "flattenedElement", "first") == "last"):
			out.set(k, v)
		case pc["flatten"] == true:
		case !seen:
			out.set(k, []any{v})
		default:
			out.set(k, append(old.([]any), v))
		}
	}
	if t := sval(pc, "target", ""); t != "" {
		d.set(t, out)
	} else {
		d.set(sval(pc, "source", ""), out)
	}
}

// javaLayout turns a Java date pattern (yyyy-MM-dd HH:mm:ss) into a Go layout.
func javaLayout(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		if p[i] == '\'' { // quoted text
			j := strings.IndexByte(p[i+1:], '\'')
			if j < 0 {
				j = len(p) - i - 1
			}
			b.WriteString(p[i+1 : i+1+j])
			i += j + 2
			continue
		}
		j := i
		for j < len(p) && p[j] == p[i] {
			j++
		}
		n := j - i
		switch c := p[i]; {
		case c == 'y' && n == 2:
			b.WriteString("06")
		case c == 'y':
			b.WriteString("2006")
		case c == 'M' && n >= 4:
			b.WriteString("January")
		case c == 'M' && n == 3:
			b.WriteString("Jan")
		case c == 'M' && n == 2:
			b.WriteString("01")
		case c == 'M':
			b.WriteString("1")
		case c == 'd' && n >= 2:
			b.WriteString("02")
		case c == 'd':
			b.WriteString("2")
		case c == 'H':
			b.WriteString("15")
		case c == 'h' && n >= 2:
			b.WriteString("03")
		case c == 'h':
			b.WriteString("3")
		case c == 'm' && n >= 2:
			b.WriteString("04")
		case c == 'm':
			b.WriteString("4")
		case c == 's' && n >= 2:
			b.WriteString("05")
		case c == 's':
			b.WriteString("5")
		case c == 'S':
			b.WriteString("." + strings.Repeat("0", n))
		case c == 'a':
			b.WriteString("PM")
		case c == 'E' && n >= 4:
			b.WriteString("Monday")
		case c == 'E':
			b.WriteString("Mon")
		case c == 'X' || c == 'Z' && n < 4:
			b.WriteString("Z07:00")
		case c == 'z':
			b.WriteString("MST")
		default:
			b.WriteString(p[i:j])
		}
		i = j
	}
	return b.String()
}

// dateTimeConverter reads source with the first match pattern that fits and writes it to target, by
// default as ISO 8601 UTC with milliseconds. A source that fits no pattern is left alone.
func dateTimeConverter(d *doc, pc map[string]any) {
	text, ok := d.vals[sval(pc, "source", "")].(string)
	if _, has := d.vals[sval(pc, "target", "")]; !ok || has && pc["overwriteIfExists"] != true {
		return
	}
	zone := func(name string) *time.Location {
		if l, err := time.LoadLocation(sval(pc, name, "UTC")); err == nil {
			return l
		}
		return time.UTC
	}
	for _, p := range strs(pc, "matchPatterns") {
		t, err := time.ParseInLocation(javaLayout(p), text, zone("sourceTimezone"))
		if err != nil {
			continue
		}
		layout := "2006-01-02T15:04:05.000Z07:00"
		if f := sval(pc, "targetFormat", ""); f != "" {
			layout = javaLayout(f)
		}
		d.set(sval(pc, "target", ""), t.In(zone("targetTimezone")).Format(layout))
		return
	}
}
