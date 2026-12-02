package obs

import (
	"context"
	"io"
	"log/slog"
)

// Required log fields (design chapter 12, LOG-006).
const (
	FieldCallID = "call_id"
	FieldBranch = "branch"
	FieldShard  = "shard"
	FieldModule = "module"
)

// requiredHandler makes sure every record carries the four required fields.
// A field the caller did not set gets a placeholder ("-" or -1), so a log line
// is never without them.
type requiredHandler struct {
	next slog.Handler
	have map[string]bool
}

func (h requiredHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h requiredHandler) Handle(ctx context.Context, r slog.Record) error {
	have := map[string]bool{}
	for k := range h.have {
		have[k] = true
	}
	r.Attrs(func(a slog.Attr) bool { have[a.Key] = true; return true })
	if !have[FieldCallID] {
		r.AddAttrs(slog.String(FieldCallID, "-"))
	}
	if !have[FieldBranch] {
		r.AddAttrs(slog.String(FieldBranch, "-"))
	}
	if !have[FieldShard] {
		r.AddAttrs(slog.Int(FieldShard, -1))
	}
	if !have[FieldModule] {
		r.AddAttrs(slog.String(FieldModule, "-"))
	}
	return h.next.Handle(ctx, r)
}

func (h requiredHandler) WithAttrs(as []slog.Attr) slog.Handler {
	have := map[string]bool{}
	for k := range h.have {
		have[k] = true
	}
	for _, a := range as {
		have[a.Key] = true
	}
	return requiredHandler{next: h.next.WithAttrs(as), have: have}
}

// WithGroup is not supported: grouping would hide the required fields.
func (h requiredHandler) WithGroup(string) slog.Handler { return h }

// NewLogger returns a JSON-lines logger that always writes call_id, branch,
// shard and module.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(requiredHandler{
		next: slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}),
		have: map[string]bool{},
	})
}

// Discard returns a logger that writes nothing and costs almost nothing.
func Discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

// Every says whether the n-th occurrence (n counts from 1) of a repeating event
// should be logged: the first ones, then every power of two, then every 1024th.
// Under attack or overload a refusal can happen thousands of times per second,
// and a log line each would make the log the problem.
func Every(n uint64) bool {
	return n > 0 && (n&(n-1) == 0 || n%1024 == 0)
}

// For returns a logger bound to one module and, optionally, one call.
func For(l *slog.Logger, module, callID, branch string, shard int) *slog.Logger {
	return l.With(FieldModule, module, FieldCallID, callID, FieldBranch, branch, FieldShard, shard)
}
