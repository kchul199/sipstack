package ua

import (
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
)

// emitEvents reports every atomic counter of a stats struct as one labelled
// counter, so a new counter cannot be forgotten in the metrics (quality review
// P0-2). The label is the field name in snake_case.
func emitEvents(emit func(name, kind, help string, value float64, labels ...string), name, help string, stats any, shard int) {
	v := reflect.ValueOf(stats).Elem()
	sh := strconv.Itoa(shard)
	for i := 0; i < v.NumField(); i++ {
		c, ok := v.Field(i).Addr().Interface().(*atomic.Uint64)
		if !ok {
			continue
		}
		emit(name, "counter", help, float64(c.Load()), "shard", sh, "event", snake(v.Type().Field(i).Name))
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

// Collect reports the server's counters: refusals (auth, trusted peers,
// Require), session timer, PRACK, re-INVITE and UPDATE events.
func (s *Server) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	emitEvents(emit, "sip_ua_server_events_total", "UA server events by kind.", &s.Stats, s.UAS.cfg.Shard)
}
