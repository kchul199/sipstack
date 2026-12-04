package obs

// The management API (M5 F6): routes behind a Bearer token, with body and
// rate limits and an audit line per request. /healthz, /readyz and
// /metrics stay open for probes and scrapers.

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// API limits (ADM-009).
const (
	APIMaxBody = 64 << 10 // bytes
	APIRate    = 10       // requests per second and source
)

// APIFunc serves one management route: it returns the HTTP status and a
// value written as JSON (nil: no body).
type APIFunc func(r *http.Request) (int, any)

type apiRoute struct {
	pattern string // "DELETE /calls/{id}"
	fn      APIFunc
}

// Protect turns the management API on: the routes added with Handle and
// /drain need "Authorization: Bearer <token>" (ADM-001). An empty token
// leaves them unregistered (404). audit gets one line per request
// (ADM-008); nil: none.
func (a *Admin) Protect(token string, audit *slog.Logger) {
	a.token, a.audit = token, audit
}

// Handle adds a management route; pattern is a net/http pattern with a
// method ("GET /calls", "DELETE /calls/{id}").
func (a *Admin) Handle(pattern string, fn APIFunc) {
	a.routes = append(a.routes, apiRoute{pattern, fn})
}

// apiHandlers registers the protected routes on mux.
func (a *Admin) apiHandlers(mux *http.ServeMux) {
	if a.token == "" {
		return
	}
	for _, rt := range a.routes {
		mux.Handle(rt.pattern, a.guard(rt.fn))
	}
	if a.Drain != nil {
		mux.Handle("/drain", a.guard(func(r *http.Request) (int, any) {
			if r.Method != http.MethodPost {
				return http.StatusMethodNotAllowed, map[string]string{"error": "POST only"}
			}
			a.Drain() // as SIGTERM (HAA-003)
			return http.StatusAccepted, map[string]string{"status": "draining"}
		}))
	}
}

// guard checks the token in constant time, applies the limits, runs fn and
// writes the audit line.
func (a *Admin) guard(fn APIFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		src := r.RemoteAddr
		if h, _, err := net.SplitHostPort(src); err == nil {
			src = h
		}
		code, body := a.serve(src, fn, w, r)
		if body != nil {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(code)
		if body != nil {
			_ = json.NewEncoder(w).Encode(body)
		}
		if a.audit != nil { // never the token or the body (ADM-008)
			lvl := slog.LevelInfo
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				lvl = slog.LevelWarn // a request that changes state stands out (ADM-012)
			}
			a.audit.Log(r.Context(), lvl, "admin", "src", src, "method", r.Method, "path", r.URL.Path, "status", code, "ms", time.Since(start).Milliseconds())
		}
	})
}

func (a *Admin) serve(src string, fn APIFunc, w http.ResponseWriter, r *http.Request) (int, any) {
	if !a.limiter().allow(src, time.Now()) { // before the token: guesses are limited too (service review V5)
		w.Header().Set("Retry-After", "1")
		return http.StatusTooManyRequests, map[string]string{"error": "rate"}
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(a.token)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
		return http.StatusUnauthorized, map[string]string{"error": "token"}
	}
	if r.ContentLength > APIMaxBody {
		return http.StatusRequestEntityTooLarge, map[string]string{"error": "body"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, APIMaxBody)
	return fn(r)
}

func (a *Admin) limiter() *rateLimit {
	a.limOnce.Do(func() { a.lim = &rateLimit{rate: APIRate, by: map[string]*bucket{}} })
	return a.lim
}

// rateLimit is a token bucket per source (ADM-009).
type rateLimit struct {
	mu   sync.Mutex
	rate float64
	by   map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (l *rateLimit) allow(src string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.by[src]
	if b == nil {
		if len(l.by) > 4096 { // forget idle sources rather than grow
			for k, v := range l.by {
				if now.Sub(v.at) > time.Minute {
					delete(l.by, k)
				}
			}
		}
		b = &bucket{tokens: l.rate, at: now}
		l.by[src] = b
	}
	b.tokens = min(l.rate, b.tokens+now.Sub(b.at).Seconds()*l.rate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// MaskConfig gives flag values for GET /config with secrets as "***"
// (ADM-005): any name that holds token, key, pass or secret.
func MaskConfig(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for k, v := range values {
		n := strings.ToLower(k)
		if v != "" && (strings.Contains(n, "token") || strings.Contains(n, "key") || strings.Contains(n, "pass") || strings.Contains(n, "secret")) {
			v = "***"
		}
		out[k] = v
	}
	return out
}
