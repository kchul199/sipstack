package obs

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sipstack/syntax"
)

// Clock is the time source of the dumper (a fake one in tests).
type Clock interface{ Now() time.Time }

// DumpConfig sets what is dumped. The zero value is the safe default: only
// masked text goes to the log and no raw dump is written (LOG-002, LOG-005).
type DumpConfig struct {
	Mask Masker
	// Raw turns the unmasked dump on. Turning it on writes an audit line (LOG-003).
	Raw bool
	// Dir is where raw dumps go; RawKeep is how long they stay (LOG-004).
	Dir     string
	RawKeep time.Duration
	// Actor names who enabled raw dumps, for the audit line.
	Actor string
	// MaxFiles caps the number of raw files (default DefaultMaxRawFiles).
	MaxFiles int
}

// Dumper writes message dumps.
type Dumper struct {
	cfg DumpConfig
	clk Clock
	log *slog.Logger

	mu    sync.Mutex
	seq   uint64
	files int // raw files written and not yet purged (this process)

	WriteErrors atomic.Uint64 // raw dumps that could not be written
	Skipped     atomic.Uint64 // raw dumps not written because MaxFiles was reached
}

// DefaultMaxRawFiles bounds the raw dump directory when MaxFiles is not set.
const DefaultMaxRawFiles = 100000

// NewDumper creates a dumper. If cfg.Raw is set it needs Dir and RawKeep > 0,
// creates Dir and writes an audit record to log.
func NewDumper(cfg DumpConfig, clk Clock, log *slog.Logger) (*Dumper, error) {
	if cfg.Mask.Keep == 0 && cfg == (DumpConfig{}) {
		cfg.Mask = DefaultMasker
	}
	d := &Dumper{cfg: cfg, clk: clk, log: log}
	if cfg.Raw {
		if cfg.Dir == "" || cfg.RawKeep <= 0 {
			return nil, fmt.Errorf("obs: raw dump needs Dir and RawKeep")
		}
		if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
			return nil, err
		}
		// an existing directory keeps its mode; raw dumps must not be readable by others
		if fi, err := os.Stat(cfg.Dir); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(cfg.Dir, 0o700); err != nil { //nolint:gosec // a directory needs x; 0700 is owner only
				return nil, fmt.Errorf("obs: raw dump directory %s is accessible to others and cannot be fixed: %w", cfg.Dir, err)
			}
		}
		For(log, "obs", "-", "-", -1).Warn("raw message dump enabled",
			"audit", "raw_dump_enabled", "actor", cfg.Actor, "dir", cfg.Dir, "keep", cfg.RawKeep.String())
	}
	return d, nil
}

// Dump logs the masked message and, when enabled, stores the raw one. The log
// line never holds the raw text.
func (d *Dumper) Dump(l *slog.Logger, dir string, msg *syntax.Message) {
	if l.Enabled(context.Background(), slog.LevelDebug) { // masking costs; skip it when nobody reads
		l.Debug("sip message", "dir", dir, "msg", string(d.cfg.Mask.MaskMessage(msg)))
	}
	if !d.cfg.Raw {
		return
	}
	d.mu.Lock()
	d.seq++
	name := fmt.Sprintf("%d-%d.raw", d.clk.Now().UnixNano(), d.seq)
	max := d.cfg.MaxFiles
	if max <= 0 {
		max = DefaultMaxRawFiles
	}
	full := d.files >= max
	if !full {
		d.files++
	}
	d.mu.Unlock()
	if full {
		d.Skipped.Add(1)
		return
	}
	// O_EXCL: never follow or overwrite an existing path (a planted symlink)
	f, err := os.OpenFile(filepath.Join(d.cfg.Dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // name is made by the dumper, not taken from input
	if err == nil {
		_, err = f.Write(StripKeys(msg.Bytes())) // numbers stay for the operator, keys do not (SRT-019)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		d.WriteErrors.Add(1)
	}
}

// Purge deletes raw dumps older than RawKeep and returns how many it removed.
// The age comes from the file name, so it follows the injected clock.
func (d *Dumper) Purge() int {
	if !d.cfg.Raw {
		return 0
	}
	ents, err := os.ReadDir(d.cfg.Dir)
	if err != nil {
		return 0
	}
	cut := d.clk.Now().Add(-d.cfg.RawKeep).UnixNano()
	n := 0
	for _, e := range ents {
		ts, _, ok := strings.Cut(e.Name(), "-")
		v, err := strconv.ParseInt(ts, 10, 64)
		if !ok || err != nil || !strings.HasSuffix(e.Name(), ".raw") {
			continue
		}
		if v < cut && os.Remove(filepath.Join(d.cfg.Dir, e.Name())) == nil {
			n++
			d.mu.Lock()
			if d.files > 0 {
				d.files--
			}
			d.mu.Unlock()
		}
	}
	return n
}
