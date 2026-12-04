package sbc

// Vendor profiles (M5 F10, CMP-002..007): what differs between kinds of
// equipment is said once per trunk by a profile name, not by flags. Two
// are built in (generic, asterisk); a rules file may add its own, each
// based on another.

import (
	"errors"
	"fmt"
	"strings"
)

// Profile is how we talk SIP to the equipment of one trunk.
type Profile struct {
	Name string
	// Rel100 is reliable provisional responses on our INVITEs (RFC 3262,
	// CMP-003): "require", "supported" or "off".
	Rel100 string
	// DTMF is how digits travel (CMP-004): "rfc4733" or "info"
	// (application/dtmf-relay in INFO).
	DTMF string
	// CallerID is the calling identity we send (RFC 3325, CMP-005): "pai",
	// "pai+rpid" (with Remote-Party-ID for older equipment) or "from".
	CallerID string
	// SessionExpires and MinSE are seconds (RFC 4028, CMP-006); 0: we ask
	// for no session timer. Refresher is "uac", "uas" or "" (let the peer).
	SessionExpires, MinSE int
	Refresher             string
	// CodecOrder is our offer's codec order (encoding names, CMP-007);
	// empty: the process order.
	CodecOrder []string
}

// ProfileFile is a profile as written in the rules file. Base names the
// profile it changes (default generic); fields left out keep the base's.
type ProfileFile struct {
	Base           string   `json:"base,omitempty"`
	Rel100         string   `json:"rel100,omitempty"`
	DTMF           string   `json:"dtmf,omitempty"`
	CallerID       string   `json:"caller_id,omitempty"`
	SessionExpires *int     `json:"session_expires,omitempty"`
	MinSE          *int     `json:"min_se,omitempty"`
	Refresher      *string  `json:"refresher,omitempty"`
	CodecOrder     []string `json:"codec_order,omitempty"`
}

// Builtin profiles (CMP-002).
var (
	// Generic is the default and changes nothing: what the B2BUA did
	// before profiles (no 100rel or session timer asked for on the B leg,
	// the caller's PAI passed as it came).
	Generic = &Profile{Name: "generic", Rel100: "off", DTMF: "rfc4733", CallerID: "pai"}
	// Asterisk matches chan_pjsip's defaults: it reads Remote-Party-ID as
	// well as PAI (send_rpid/trust_id_inbound), takes 100rel, and offers
	// ulaw before alaw.
	Asterisk = &Profile{Name: "asterisk", Rel100: "supported", DTMF: "rfc4733", CallerID: "pai+rpid",
		SessionExpires: 1800, MinSE: 90, Refresher: "uac", CodecOrder: []string{"PCMU", "PCMA", "G722"}}
	// FreeSWITCH matches mod_sofia's usual settings (CMP-009): 100rel and
	// session timers on (enable-100rel, enable-timer, session-timeout
	// 1800), the caller in P-Asserted-Identity (caller-id-type pid),
	// RFC 2833 digits, PCMU first.
	FreeSWITCH = &Profile{Name: "freeswitch", Rel100: "supported", DTMF: "rfc4733", CallerID: "pai",
		SessionExpires: 1800, MinSE: 90, Refresher: "uac", CodecOrder: []string{"PCMU", "PCMA", "G722"}}
)

var builtin = map[string]*Profile{"generic": Generic, "asterisk": Asterisk, "freeswitch": FreeSWITCH}

// compileProfiles resolves the file's profiles over the built-in ones.
func compileProfiles(files map[string]ProfileFile) (map[string]*Profile, error) {
	out := map[string]*Profile{}
	for n, p := range builtin {
		out[n] = p
	}
	var resolve func(name string, depth int) (*Profile, error)
	resolve = func(name string, depth int) (*Profile, error) {
		if p, ok := out[name]; ok {
			return p, nil
		}
		f, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("profile %q is not defined", name)
		}
		if depth > 8 {
			return nil, fmt.Errorf("profile %q: bases go round", name)
		}
		if !nameRe.MatchString(name) {
			return nil, fmt.Errorf("profile %q: %w", name, errName)
		}
		baseName := f.Base
		if baseName == "" {
			baseName = "generic"
		}
		base, err := resolve(baseName, depth+1)
		if err != nil {
			return nil, err
		}
		p := *base
		p.Name = name
		if err := p.apply(f); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
		out[name] = &p
		return &p, nil
	}
	for n := range files {
		if _, err := resolve(n, 0); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (p *Profile) apply(f ProfileFile) error {
	set := func(dst *string, v string, allowed ...string) error {
		if v == "" {
			return nil
		}
		for _, a := range allowed {
			if v == a {
				*dst = v
				return nil
			}
		}
		return fmt.Errorf("%q is not one of %s", v, strings.Join(allowed, ", "))
	}
	if err := errors.Join(
		set(&p.Rel100, f.Rel100, "require", "supported", "off"),
		set(&p.DTMF, f.DTMF, "rfc4733", "info"),
		set(&p.CallerID, f.CallerID, "pai", "pai+rpid", "from"),
	); err != nil {
		return err
	}
	if f.SessionExpires != nil {
		p.SessionExpires = *f.SessionExpires
	}
	if f.MinSE != nil {
		p.MinSE = *f.MinSE
	}
	if f.Refresher != nil {
		p.Refresher = *f.Refresher
	}
	switch {
	case p.SessionExpires != 0 && p.SessionExpires < 90, p.MinSE < 0, p.SessionExpires != 0 && p.MinSE > p.SessionExpires:
		return errors.New("session_expires must be 0 or at least 90 (RFC 4028 §4), and min_se at most it")
	case p.Refresher != "" && p.Refresher != "uac" && p.Refresher != "uas":
		return errors.New(`refresher must be "uac", "uas" or ""`)
	}
	if len(f.CodecOrder) > 0 {
		p.CodecOrder = append([]string(nil), f.CodecOrder...)
	}
	return nil
}

// ProfileOf is the trunk's profile; generic for no trunk.
func ProfileOf(t *Trunk) *Profile {
	if t == nil || t.Prof == nil {
		return Generic
	}
	return t.Prof
}

// OrderCodecs puts names in the profile's order: the listed ones first in
// that order, the rest after as they were (CMP-007).
func (p *Profile) OrderCodecs(names []string) []string {
	if len(p.CodecOrder) == 0 {
		return names
	}
	out := make([]string, 0, len(names))
	used := make([]bool, len(names))
	for _, want := range p.CodecOrder {
		for i, n := range names {
			if !used[i] && strings.EqualFold(n, want) {
				out, used[i] = append(out, n), true
			}
		}
	}
	for i, n := range names {
		if !used[i] {
			out = append(out, n)
		}
	}
	return out
}
