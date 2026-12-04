// Package sbc is the policy at the trust boundary (M5 F4): which trunk a
// request belongs to, whether it may in (admission), which headers cross,
// how numbers change, and the media rules of the trunk. The rules come from
// one JSON file (-sbc-rules) and can be reloaded without a restart.
//
// The package depends on syntax only (test/depcheck): ua, b2b and proxy
// call it.
package sbc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

// File is the rule file as written (JSON). Unknown keys are errors
// (SBC-023).
type File struct {
	// Default is what happens to a request of no trunk: "reject" (403, the
	// default) or the name of a trunk to treat it as.
	Default string      `json:"default,omitempty"`
	Trunks  []TrunkFile `json:"trunks"`
	// Profiles adds vendor profiles to the built-in generic and asterisk
	// (F10, CMP-002).
	Profiles map[string]ProfileFile `json:"profiles,omitempty"`
}

// TrunkFile is one trunk as written.
type TrunkFile struct {
	Name         string       `json:"name"`
	Sources      []string     `json:"sources,omitempty"`     // CIDRs
	TLSDomains   []string     `json:"tls_domains,omitempty"` // verified client certificate domains (TLS-016)
	MaxCalls     int          `json:"max_calls,omitempty"`   // 0: no limit
	CPS          float64      `json:"cps,omitempty"`         // INVITEs per second, 0: no limit
	Burst        int          `json:"burst,omitempty"`       // bucket size, default max(1, cps)
	BlockSources []string     `json:"block_sources,omitempty"`
	BlockFrom    []string     `json:"block_from,omitempty"` // regexps on the From user part
	HeadersIn    HeaderFile   `json:"headers_in,omitempty"`
	HeadersOut   HeaderFile   `json:"headers_out,omitempty"`
	UserAgent    *string      `json:"user_agent,omitempty"` // absent: keep; "": remove; else replace
	NumbersIn    []NumberFile `json:"numbers_in,omitempty"`
	NumbersOut   []NumberFile `json:"numbers_out,omitempty"`
	Codecs       []string     `json:"codecs,omitempty"`       // allowed encoding names; empty: all
	SRTP         string       `json:"srtp,omitempty"`         // off, optional, required; empty: the process default
	PlainBridge  *bool        `json:"plain_bridge,omitempty"` // SRTP on one leg, plain on the other (default true)
	Profile      string       `json:"profile,omitempty"`      // vendor profile (F10)
}

// HeaderFile is a header policy: an allow list or a strip list, not both.
type HeaderFile struct {
	Allow []string `json:"allow,omitempty"`
	Strip []string `json:"strip,omitempty"`
}

// NumberFile is one number rule.
type NumberFile struct {
	Field   string `json:"field"` // ruri, from, to, pai
	Match   string `json:"match"`
	Replace string `json:"replace"`
}

// Rules are compiled rules: what the engine runs. A Rules value is never
// changed after Compile; a reload makes a new one (SBC-024, SBC-025).
type Rules struct {
	Default *Trunk // nil: reject
	Trunks  []*Trunk
}

// Trunk is a compiled trunk.
type Trunk struct {
	Name                  string
	Sources, BlockSources []netip.Prefix
	TLSDomains            []string
	MaxCalls              int
	CPS                   float64
	Burst                 int
	BlockFrom             []*regexp.Regexp
	InAllow, InStrip      map[string]bool
	OutStrip              map[string]bool
	UserAgent             *string
	NumbersIn, NumbersOut []NumberRule
	Codecs                []string
	SRTP                  string
	PlainBridge           bool
	Profile               string
	Prof                  *Profile // resolved (CMP-002); generic when Profile is empty
}

// NumberRule is a compiled number rule.
type NumberRule struct {
	Field   string
	Match   *regexp.Regexp
	Replace string
	Text    string // as written, for the metric label: "field match"
}

// mandatory headers are never removed by a header policy (SBC-006,
// RFC 3261 §8.1.1).
var mandatory = map[string]bool{
	"via": true, "from": true, "to": true, "call-id": true, "cseq": true, "max-forwards": true,
	"contact": true, "content-type": true, "content-length": true, "content-encoding": true,
	"content-disposition": true, "content-language": true, "route": true, "record-route": true,
	"require": true, "proxy-require": true,
}

// compact forms of the mandatory headers (RFC 3261 §7.3.3).
var compact = map[string]string{"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
	"c": "content-type", "l": "content-length", "e": "content-encoding", "k": "supported", "s": "subject"}

func canon(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if c, ok := compact[n]; ok {
		return c
	}
	return n
}

// Mandatory reports whether a header may not be removed by policy.
func Mandatory(name string) bool { return mandatory[canon(name)] }

// Load reads and compiles a rule file.
func Load(path string) (*Rules, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the rules file
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse compiles rules from JSON; any error names what is wrong (SBC-023).
func Parse(b []byte) (*Rules, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var f File
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("sbc rules: %w", err)
	}
	return Compile(f)
}

// Compile checks f and builds the rules.
func Compile(f File) (*Rules, error) {
	r := &Rules{}
	profs, err := compileProfiles(f.Profiles)
	if err != nil {
		return nil, fmt.Errorf("sbc rules: %w", err)
	}
	seen := map[string]bool{}
	for i, tf := range f.Trunks {
		t, err := compileTrunk(tf)
		if err != nil {
			return nil, fmt.Errorf("sbc rules: trunk %d (%q): %w", i+1, tf.Name, err)
		}
		name := tf.Profile
		if name == "" {
			name = "generic"
		}
		if t.Prof = profs[name]; t.Prof == nil {
			return nil, fmt.Errorf("sbc rules: trunk %d (%q): profile %q is not defined", i+1, tf.Name, name)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("sbc rules: trunk name %q twice", t.Name)
		}
		seen[t.Name] = true
		r.Trunks = append(r.Trunks, t)
	}
	if len(r.Trunks) == 0 { // every call would get 403: a mistake, not a policy (SBC-030)
		return nil, errors.New("sbc rules: no trunk; every call would be refused")
	}
	switch f.Default {
	case "", "reject":
	default:
		for _, t := range r.Trunks {
			if t.Name == f.Default {
				r.Default = t
			}
		}
		if r.Default == nil {
			return nil, fmt.Errorf("sbc rules: default %q is no trunk", f.Default)
		}
	}
	return r, nil
}

var errName = errors.New("name must be 1-64 of letters, digits, '-', '_', '.'")

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func compileTrunk(tf TrunkFile) (*Trunk, error) {
	if !nameRe.MatchString(tf.Name) {
		return nil, errName
	}
	t := &Trunk{Name: tf.Name, TLSDomains: tf.TLSDomains, MaxCalls: tf.MaxCalls, CPS: tf.CPS, Burst: tf.Burst,
		UserAgent: tf.UserAgent, Codecs: tf.Codecs, SRTP: tf.SRTP, PlainBridge: true, Profile: tf.Profile}
	if tf.PlainBridge != nil {
		t.PlainBridge = *tf.PlainBridge
	}
	if tf.MaxCalls < 0 || tf.CPS < 0 || tf.Burst < 0 {
		return nil, errors.New("max_calls, cps and burst may not be negative")
	}
	if t.Burst == 0 && t.CPS > 0 {
		t.Burst = int(t.CPS)
		if t.Burst < 1 {
			t.Burst = 1
		}
	}
	var err error
	if t.Sources, err = prefixes(tf.Sources); err != nil {
		return nil, err
	}
	if t.BlockSources, err = prefixes(tf.BlockSources); err != nil {
		return nil, err
	}
	for _, p := range tf.BlockFrom {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("block_from %q: %w", p, err)
		}
		t.BlockFrom = append(t.BlockFrom, re)
	}
	if len(tf.HeadersIn.Allow) > 0 && len(tf.HeadersIn.Strip) > 0 {
		return nil, errors.New("headers_in: allow or strip, not both")
	}
	if len(tf.HeadersOut.Allow) > 0 {
		return nil, errors.New("headers_out: only strip (a B2BUA builds its own headers)")
	}
	t.InAllow, t.InStrip, t.OutStrip = set(tf.HeadersIn.Allow), set(tf.HeadersIn.Strip), set(tf.HeadersOut.Strip)
	for h := range t.InStrip {
		if mandatory[h] {
			return nil, fmt.Errorf("headers_in: %s may not be stripped", h)
		}
	}
	for h := range t.OutStrip {
		if mandatory[h] {
			return nil, fmt.Errorf("headers_out: %s may not be stripped", h)
		}
	}
	if t.NumbersIn, err = numberRules(tf.NumbersIn); err != nil {
		return nil, fmt.Errorf("numbers_in: %w", err)
	}
	if t.NumbersOut, err = numberRules(tf.NumbersOut); err != nil {
		return nil, fmt.Errorf("numbers_out: %w", err)
	}
	switch tf.SRTP {
	case "", "off", "optional", "required":
	default:
		return nil, fmt.Errorf("srtp %q: off, optional or required", tf.SRTP)
	}
	for _, c := range tf.Codecs {
		if c == "" || strings.ContainsAny(c, " /") {
			return nil, fmt.Errorf("codec %q: an encoding name like PCMU", c)
		}
	}
	return t, nil
}

func prefixes(ss []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%q is no CIDR or address", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func set(ss []string) map[string]bool {
	if len(ss) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, s := range ss {
		m[canon(s)] = true
	}
	return m
}

func numberRules(fs []NumberFile) ([]NumberRule, error) {
	var out []NumberRule
	for _, f := range fs {
		switch f.Field {
		case "ruri", "from", "to", "pai":
		default:
			return nil, fmt.Errorf("field %q: ruri, from, to or pai", f.Field)
		}
		re, err := regexp.Compile(f.Match)
		if err != nil {
			return nil, fmt.Errorf("match %q: %w", f.Match, err)
		}
		out = append(out, NumberRule{Field: f.Field, Match: re, Replace: f.Replace, Text: f.Field + " " + f.Match})
	}
	return out, nil
}

// Match finds the trunk of a request from src (and, over TLS, the verified
// peer domain): the first trunk whose sources hold src or whose TLS domains
// hold domain, else the default; nil means reject (SBC-001).
func (r *Rules) Match(src netip.Addr, domain string) *Trunk {
	src = src.Unmap()
	for _, t := range r.Trunks {
		for _, p := range t.Sources {
			if p.Contains(src) {
				return t
			}
		}
		if domain != "" {
			for _, d := range t.TLSDomains {
				if strings.EqualFold(d, domain) {
					return t
				}
			}
		}
	}
	return r.Default
}

// Trunk finds a trunk by name.
func (r *Rules) Trunk(name string) *Trunk {
	for _, t := range r.Trunks {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// CodecListed reports whether the trunk's list names an encoding.
func (t *Trunk) CodecListed(name string) bool {
	return t != nil && len(t.Codecs) > 0 && t.CodecAllowed(name)
}

// CodecAllowed reports whether the trunk allows an encoding (SBC-021): any
// with no list.
func (t *Trunk) CodecAllowed(name string) bool {
	if t == nil || len(t.Codecs) == 0 {
		return true
	}
	for _, c := range t.Codecs {
		if strings.EqualFold(c, name) {
			return true
		}
	}
	return false
}
