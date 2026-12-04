package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"time"

	"sipstack/b2b"
	"sipstack/internal/adminapi"
	"sipstack/internal/shard"
	"sipstack/obs"
	"sipstack/transaction"
)

// adminRoutes adds vbgw's management API (M5 F6) to adm: calls, ending a
// call, media processes, configuration and reload. Without VBGW_ADMIN_TOKEN
// only the probes and /metrics are served.
func adminRoutes(adm *obs.Admin, st *transaction.Stack, tus []*tu, mm *b2b.MediaPool, items []adminapi.Item) {
	if !adminapi.Setup(adm, "VBGW_ADMIN_TOKEN", flag.CommandLine, obs.NewLogger(os.Stderr, slog.LevelInfo).With("module", "admin"), items) {
		say("admin: VBGW_ADMIN_TOKEN not set, management API off (probes and /metrics only)")
		return
	}
	adm.Handle("GET /calls", func(*http.Request) (int, any) { // ADM-003: every shard, within a second
		ch := make(chan []b2b.CallInfo, len(tus))
		for _, t := range tus {
			t.b.Calls(func(c []b2b.CallInfo) { ch <- c })
		}
		out, partial := []b2b.CallInfo{}, false
		deadline := time.After(time.Second)
		for range tus {
			select {
			case c := <-ch:
				out = append(out, c...)
			case <-deadline:
				partial = true
			}
			if partial {
				break
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
		return http.StatusOK, map[string]any{"calls": out, "partial": partial}
	})
	adm.Handle("DELETE /calls/{id}", func(r *http.Request) (int, any) { // ADM-004
		id := r.PathValue("id")
		res := make(chan bool, 1)
		b := tus[shard.Index(id, len(tus))].b // the call's shard, where Post runs this
		if err := st.Post(id, func() { res <- b.EndCall(id) }); err != nil {
			return http.StatusServiceUnavailable, map[string]string{"error": err.Error()}
		}
		select {
		case ok := <-res:
			if !ok {
				return http.StatusNotFound, map[string]string{"error": "no such call"}
			}
			return http.StatusOK, map[string]string{"status": "ending"}
		case <-time.After(time.Second):
			return http.StatusServiceUnavailable, map[string]string{"error": "shard busy"}
		}
	})
	adm.Handle("GET /media", func(*http.Request) (int, any) { return http.StatusOK, mm.Media() }) // ADM-007
}
