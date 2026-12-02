package media

import (
	"reflect"
	"strings"
	"sync/atomic"
	"unicode"
)

// AddTo adds every counter of s into dst. An application keeps a running
// total this way, since a session's own counters go away with the call.
func (s *SessionStats) AddTo(dst *SessionStats) {
	a, b := reflect.ValueOf(s).Elem(), reflect.ValueOf(dst).Elem()
	for i := 0; i < a.NumField(); i++ {
		x, ok1 := a.Field(i).Addr().Interface().(*atomic.Uint64)
		y, ok2 := b.Field(i).Addr().Interface().(*atomic.Uint64)
		if ok1 && ok2 {
			y.Add(x.Load())
		}
	}
}

// Collect reports every counter as sip_media_events_total{event=...}.
func (s *SessionStats) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	v := reflect.ValueOf(s).Elem()
	for i := 0; i < v.NumField(); i++ {
		if c, ok := v.Field(i).Addr().Interface().(*atomic.Uint64); ok {
			emit("sip_media_events_total", "counter", "Media events of ended calls by kind.", float64(c.Load()), "event", snake(v.Type().Field(i).Name))
		}
	}
}

func snake(s string) string {
	var b strings.Builder
	r := []rune(s)
	for i, c := range r {
		if unicode.IsUpper(c) {
			if i > 0 && (unicode.IsLower(r[i-1]) || i+1 < len(r) && unicode.IsLower(r[i+1])) {
				b.WriteByte('_')
			}
			c = unicode.ToLower(c)
		}
		b.WriteRune(c)
	}
	return b.String()
}
