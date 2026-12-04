package cdr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/obs"
)

// Config is where records go. The zero value of a field means its default.
type Config struct {
	Dir        string        // JSON lines directory; empty = no files
	MaxBytes   int64         // rotate at this size (default 100 MB, CDR-004)
	MaxAge     time.Duration // rotate at this age (default 1 hour)
	Queue      int           // records waiting for the writer (default 10000, CDR-005)
	RawNumbers bool          // keep numbers unmasked (-cdr-raw-numbers, CDR-003)
	Node       string        // filled into records without one

	Hook       string        // collector URL for batched POSTs; empty = none (CDR-006)
	HookToken  string        // sent as "Authorization: Bearer" (from the environment, CDR-007)
	HookBatch  int           // records per POST (default 100)
	HookWait   time.Duration // longest wait to fill a batch (default 1 s)
	HookMaxGap time.Duration // longest retry wait (default 60 s)
	HookClient *http.Client  // default: a client that verifies TLS (CDR-007)

	Log *slog.Logger
	Now func() time.Time // tests
}

const (
	current = "cdr.jsonl" // the file being written; a full one becomes cdr-<end>.jsonl
	nameFmt = "20060102T150405.000Z"
)

// Writer takes records from the shards and writes them.
type Writer struct {
	cfg  Config
	q    chan []byte // marshalled records for the file
	hq   chan []byte // and for the hook
	done chan struct{}
	hdne chan struct{}
	stop chan struct{} // closed by Close: give up hook retries
	mu   sync.RWMutex  // closed and the close of q against Emit (review D1)
	shut bool

	f       *os.File
	bw      *bufio.Writer
	pend    uint64 // records in bw not yet flushed: Written counts them once on disk
	size    int64
	opened  time.Time
	lastErr time.Time

	Queued, Written, Dropped, WriteFailed, Rotations atomic.Uint64
	HookSent, HookFailed, HookDropped                atomic.Uint64
	inflight                                         atomic.Int64 // records of the batch being sent or retried
}

// Open starts the writer; with neither Dir nor Hook it is a writer that
// drops nothing and writes nothing (Emit is cheap).
func Open(cfg Config) (*Writer, error) {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 100 << 20
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = time.Hour
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 10000
	}
	if cfg.HookBatch <= 0 {
		cfg.HookBatch = 100
	}
	if cfg.HookWait <= 0 {
		cfg.HookWait = time.Second
	}
	if cfg.HookMaxGap <= 0 {
		cfg.HookMaxGap = 60 * time.Second
	}
	if cfg.HookClient == nil {
		cfg.HookClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	w := &Writer{cfg: cfg, q: make(chan []byte, cfg.Queue), done: make(chan struct{}), hdne: make(chan struct{}), stop: make(chan struct{})}
	if cfg.Dir != "" {
		if err := os.MkdirAll(cfg.Dir, 0o750); err != nil {
			return nil, fmt.Errorf("cdr: %w", err)
		}
		if err := w.open(); err != nil {
			return nil, err
		}
	}
	if cfg.Hook != "" {
		w.hq = make(chan []byte, cfg.Queue)
		go w.hookLoop()
	} else {
		close(w.hdne)
	}
	go w.loop()
	return w, nil
}

// Enabled says whether records go anywhere.
func (w *Writer) Enabled() bool { return w != nil && (w.cfg.Dir != "" || w.cfg.Hook != "") }

// Emit queues r and never blocks: a full queue drops it and counts
// (CDR-005). It masks numbers unless the writer keeps them (CDR-003).
// Safe from any goroutine; r must not be used afterwards.
func (w *Writer) Emit(r *Record) {
	if !w.Enabled() {
		return
	}
	if r.Node == "" {
		r.Node = w.cfg.Node
	}
	if !w.cfg.RawNumbers {
		r.mask(obs.DefaultMasker)
	}
	r.Finish()
	b, err := json.Marshal(r)
	if err != nil {
		w.Dropped.Add(1)
		return
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.shut { // a record that arrives after Close (a late media answer) is dropped, counted
		w.Dropped.Add(1)
		return
	}
	select {
	case w.q <- b:
		w.Queued.Add(1)
	default:
		w.Dropped.Add(1)
	}
}

// Close writes what is queued, gives the hook until ctx ends to send the
// rest, and reports how many records were left unwritten (CDR-008).
func (w *Writer) Close(ctx context.Context) int {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	if !w.shut {
		w.shut = true
		close(w.q)
	}
	w.mu.Unlock()
	left := 0
	select {
	case <-w.done:
	case <-ctx.Done():
		left += len(w.q)
	}
	select {
	case <-w.hdne:
	case <-ctx.Done():
		close(w.stop)
		<-w.hdne
	}
	if w.hq != nil {
		left += len(w.hq) + int(w.inflight.Load())
	}
	return left
}

// loop writes records to the file and hands them to the hook.
func (w *Writer) loop() {
	defer close(w.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case b, ok := <-w.q:
			if !ok {
				w.closeFile()
				if w.hq != nil {
					close(w.hq)
				}
				return
			}
			w.write(b)
			if w.hq != nil {
				select {
				case w.hq <- b:
				default:
					w.HookDropped.Add(1)
				}
			}
			if len(w.q) == 0 {
				w.flush()
			}
		case <-tick.C:
			w.flush()
			if w.f != nil && w.size > 0 && w.cfg.Now().Sub(w.opened) >= w.cfg.MaxAge {
				w.rotate()
			}
		}
	}
}

func (w *Writer) write(b []byte) {
	if w.cfg.Dir == "" {
		return
	}
	if w.f == nil { // a failed open or rotation: try again
		if err := w.open(); err != nil {
			w.fail(err)
			return
		}
	}
	if w.size > 0 && (w.size+int64(len(b))+1 > w.cfg.MaxBytes || w.cfg.Now().Sub(w.opened) >= w.cfg.MaxAge) {
		w.rotate()
		if w.f == nil {
			w.fail(errors.New("rotation failed"))
			return
		}
	}
	if _, err := w.bw.Write(append(b, '\n')); err != nil {
		w.fail(err)
		return
	}
	w.size += int64(len(b)) + 1
	w.pend++
}

// flush puts the buffer on disk; only then are its records written
// (review V2: the counter said more than the file held).
func (w *Writer) flush() {
	if w.bw != nil {
		if err := w.bw.Flush(); err != nil {
			w.fail(err)
			return
		}
		w.Written.Add(w.pend)
		w.pend = 0
	}
}

// fail counts a write that did not happen and logs at most once a minute
// (CDR-009). The bufio writer stays failed until the file is reopened.
func (w *Writer) fail(err error) {
	w.WriteFailed.Add(max(w.pend, 1))
	w.pend = 0
	if now := w.cfg.Now(); now.Sub(w.lastErr) >= time.Minute {
		w.lastErr = now
		w.cfg.Log.Error("cdr: write failed", "err", err.Error())
	}
	if w.f != nil {
		_ = w.f.Close()
		w.f, w.bw = nil, nil
	}
}

func (w *Writer) open() error {
	f, err := os.OpenFile(filepath.Join(w.cfg.Dir, current), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("cdr: %w", err)
	}
	size, err := cutPartial(f)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("cdr: %w", err)
	}
	w.f, w.bw, w.size, w.opened = f, bufio.NewWriterSize(f, 64<<10), size, w.cfg.Now()
	return nil
}

// cutPartial drops a last line that a failed write (a full disk) left
// without its newline, so the next record starts a line of its own
// (review V2). It gives the size after.
func cutPartial(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := fi.Size()
	if size == 0 {
		return 0, nil
	}
	buf := make([]byte, 64<<10)
	end := size
	for end > 0 {
		n := int64(len(buf))
		if n > end {
			n = end
		}
		if _, err := f.ReadAt(buf[:n], end-n); err != nil {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			cut := end - n + int64(i) + 1
			if cut == size {
				return size, nil
			}
			return cut, f.Truncate(cut)
		}
		end -= n
	}
	return 0, f.Truncate(0)
}

// rotate closes the current file under the name of its end time and opens
// a new one (CDR-004).
func (w *Writer) rotate() {
	w.flush()
	if w.f == nil {
		return
	}
	_ = w.f.Close()
	w.f, w.bw = nil, nil
	end := w.cfg.Now().UTC()
	name := filepath.Join(w.cfg.Dir, "cdr-"+end.Format(nameFmt)+".jsonl")
	for i := 1; exists(name); i++ { // two rotations in one millisecond
		name = filepath.Join(w.cfg.Dir, fmt.Sprintf("cdr-%s-%d.jsonl", end.Format(nameFmt), i))
	}
	if err := os.Rename(filepath.Join(w.cfg.Dir, current), name); err != nil {
		w.fail(err)
	}
	w.Rotations.Add(1)
	if err := w.open(); err != nil {
		w.fail(err)
	}
}

func (w *Writer) closeFile() {
	w.flush()
	if w.f != nil {
		_ = w.f.Close()
		w.f, w.bw = nil, nil
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// hookLoop sends batches to the collector: up to HookBatch records or
// HookWait, retried with doubling waits up to HookMaxGap (CDR-006). While
// it waits, new records queue in hq; past its limit they are dropped and
// counted by loop.
func (w *Writer) hookLoop() {
	defer close(w.hdne)
	var batch [][]byte
	gap := time.Duration(0)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	closed := false
	for {
		if !closed && len(batch) < w.cfg.HookBatch {
			if len(batch) == 0 {
				select {
				case b, ok := <-w.hq:
					if !ok {
						return
					}
					batch = append(batch, b)
					timer.Reset(w.cfg.HookWait)
				case <-w.stop:
					return
				}
				continue
			}
			select {
			case b, ok := <-w.hq:
				if !ok {
					closed = true
					break
				}
				batch = append(batch, b)
				continue
			case <-timer.C:
			}
		}
		if len(batch) == 0 {
			return
		}
		w.inflight.Store(int64(len(batch))) // Close counts it among the records left (CDR-014)
		sent := true
		for { // the same batch again after each wait, new records or not (review V1)
			err := w.post(batch)
			if err == nil {
				break
			}
			w.HookFailed.Add(1)
			var re rejected
			if errors.As(err, &re) { // the collector refuses this batch: sending it again changes nothing (CDR-015)
				w.HookDropped.Add(uint64(len(batch)))
				w.cfg.Log.Warn("cdr: hook refused the batch, dropped", "status", int(re), "records", len(batch))
				sent = false
				break
			}
			gap = min(max(2*gap, time.Second), w.cfg.HookMaxGap)
			w.cfg.Log.Warn("cdr: hook failed", "err", err.Error(), "records", len(batch), "retry_in", gap.String())
			select {
			case <-time.After(gap):
			case <-w.stop:
				w.HookDropped.Add(uint64(len(batch))) // given up at Close: counted (review V14)
				return
			}
		}
		w.inflight.Store(0)
		if sent {
			w.HookSent.Add(uint64(len(batch)))
		}
		batch, gap = batch[:0], 0
		if closed {
			// drain what is left in hq
			for b := range w.hq {
				batch = append(batch, b)
				if len(batch) >= w.cfg.HookBatch {
					break
				}
			}
			if len(batch) == 0 {
				return
			}
		}
	}
}

// post sends one batch as JSON lines.
func (w *Writer) post(batch [][]byte) error {
	body := bytes.Join(batch, []byte{'\n'})
	body = append(body, '\n')
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		select {
		case <-w.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.Hook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if w.cfg.HookToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.HookToken)
	}
	resp, err := w.cfg.HookClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	switch c := resp.StatusCode; {
	case c/100 == 2:
		return nil
	case c/100 == 4 && c != 408 && c != 429:
		return rejected(c)
	default:
		return fmt.Errorf("collector answered %d", c)
	}
}

// rejected is a 4xx answer other than 408 and 429: the batch itself is
// refused and a retry would be refused too (CDR-015).
type rejected int

func (r rejected) Error() string { return fmt.Sprintf("collector refused the batch: %d", int(r)) }

// Collect reports the writer's counters (CDR-005, CDR-006, CDR-009).
func (w *Writer) Collect(emit func(name, kind, help string, value float64, labels ...string)) {
	if !w.Enabled() {
		return
	}
	emit("cdr_queued_total", "counter", "records queued", float64(w.Queued.Load()))
	emit("cdr_written_total", "counter", "records written to the file", float64(w.Written.Load()))
	emit("cdr_dropped_total", "counter", "records dropped: queue full", float64(w.Dropped.Load()))
	emit("cdr_write_failed_total", "counter", "records not written: file errors", float64(w.WriteFailed.Load()))
	emit("cdr_rotations_total", "counter", "files rotated", float64(w.Rotations.Load()))
	emit("cdr_queue_depth", "gauge", "records waiting for the writer", float64(len(w.q)))
	if w.cfg.Hook != "" {
		emit("cdr_hook_sent_total", "counter", "records the collector accepted", float64(w.HookSent.Load()))
		emit("cdr_hook_failed_total", "counter", "failed POSTs (retried)", float64(w.HookFailed.Load()))
		emit("cdr_hook_dropped_total", "counter", "records dropped: hook queue full", float64(w.HookDropped.Load()))
	}
}

// CheckFlags checks the CDR settings at start, so a bad value ends the
// program with code 2 instead of being replaced or failing at every record
// (service review V10): sizes and ages are positive, and the hook, when
// set, is an absolute http or https URL.
func CheckFlags(maxMB int, maxAge time.Duration, hook string) error {
	if maxMB <= 0 {
		return fmt.Errorf("-cdr-max-mb: %d is not positive", maxMB)
	}
	if maxAge <= 0 {
		return fmt.Errorf("-cdr-max-age: %v is not positive", maxAge)
	}
	if hook == "" {
		return nil
	}
	u, err := url.Parse(hook)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("-cdr-hook: not an http or https URL") // the URL may carry credentials: not repeated
	}
	return nil
}
