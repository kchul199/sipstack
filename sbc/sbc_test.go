package sbc

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sipstack/syntax"
)

const rulesJSON = `{
  "default": "reject",
  "trunks": [
    {"name": "pbx", "sources": ["10.0.0.0/24", "192.0.2.7"], "max_calls": 2, "cps": 2, "burst": 3,
     "block_sources": ["10.0.0.99"], "block_from": ["^anonymous$", "^99"],
     "headers_in": {"strip": ["X-Internal", "P-Charging-Vector"]},
     "headers_out": {"strip": ["X-Debug"]},
     "user_agent": "edge",
     "numbers_in": [{"field": "ruri", "match": "^0(\\d+)$", "replace": "+82$1"},
                    {"field": "ruri", "match": "^(\\d+)$", "replace": "never"},
                    {"field": "from", "match": "^(\\d{4})$", "replace": "ext-$1"}],
     "numbers_out": [{"field": "to", "match": "^\\+82(\\d+)$", "replace": "0$1"},
                     {"field": "pai", "match": "^(.*)$", "replace": "$1<bad>"}],
     "codecs": ["PCMA"], "srtp": "required", "plain_bridge": false},
    {"name": "partner", "tls_domains": ["partner.example"], "headers_in": {"allow": ["X-Keep"]}, "user_agent": ""}
  ]
}`

func rules(t *testing.T) *Rules {
	t.Helper()
	r, err := Parse([]byte(rulesJSON))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// Requests map to a trunk by source or TLS domain; nothing matched is the
// default (reject here, or a named trunk).
// req: SBC-001
func TestMatch(t *testing.T) {
	r := rules(t)
	cases := map[string]string{"10.0.0.5": "pbx", "192.0.2.7": "pbx", "::ffff:10.0.0.9": "pbx", "10.0.1.5": ""}
	for src, want := range cases {
		got := r.Match(ip(src), "")
		if (got == nil && want != "") || (got != nil && got.Name != want) {
			t.Errorf("%s: %v", src, got)
		}
	}
	if got := r.Match(ip("203.0.113.1"), "PARTNER.example"); got == nil || got.Name != "partner" {
		t.Fatalf("tls domain: %v", got)
	}
	r2, err := Parse([]byte(`{"default": "any", "trunks": [{"name": "any"}]}`))
	if err != nil || r2.Match(ip("198.51.100.1"), "").Name != "any" {
		t.Fatal(err)
	}
	e := New(r)
	if d := e.Admit(ip("10.9.9.9"), "", "1001", time.Now()); d.Code != 403 || d.Reason != ReasonNoTrunk {
		t.Fatalf("%+v", d)
	}
}

// The trunk's call limit gives 503 with Retry-After; a released call frees
// its slot, and releasing twice frees one.
// req: SBC-002
func TestMaxCalls(t *testing.T) {
	e := New(rules(t))
	now := time.Now()
	a := e.Admit(ip("10.0.0.5"), "", "1001", now)
	b := e.Admit(ip("10.0.0.5"), "", "1001", now)
	c := e.Admit(ip("10.0.0.5"), "", "1001", now)
	if a.Code != 0 || b.Code != 0 || c.Code != 503 || c.RetryAfter != RetryAfterSecs || c.Reason != ReasonCalls {
		t.Fatalf("%+v %+v %+v", a, b, c)
	}
	a.Release()
	a.Release()
	if e.Calls("pbx") != 1 {
		t.Fatalf("calls %d", e.Calls("pbx"))
	}
	if d := e.Admit(ip("10.0.0.5"), "", "1001", now); d.Code != 0 {
		t.Fatalf("%+v", d)
	}
}

// INVITEs per second: a burst of 3, then 2 a second.
// req: SBC-003
func TestRate(t *testing.T) {
	r, _ := Parse([]byte(`{"trunks": [{"name": "t", "sources": ["10.0.0.0/8"], "cps": 2, "burst": 3}]}`))
	e := New(r)
	t0 := time.Unix(1000, 0)
	ok := 0
	for i := 0; i < 5; i++ {
		d := e.Admit(ip("10.0.0.1"), "", "x", t0)
		if d.Code == 0 {
			ok++
			d.Release()
		} else if d.Code != 503 || d.Reason != ReasonRate {
			t.Fatalf("%+v", d)
		}
	}
	if ok != 3 {
		t.Fatalf("burst: %d", ok)
	}
	ok = 0
	for i := 0; i < 4; i++ {
		if d := e.Admit(ip("10.0.0.1"), "", "x", t0.Add(time.Second)); d.Code == 0 {
			ok++
		}
	}
	if ok != 2 {
		t.Fatalf("after one second: %d", ok)
	}
}

// Blocked sources and From users get 403.
// req: SBC-004
func TestBlock(t *testing.T) {
	e := New(rules(t))
	for _, c := range []struct{ src, from string }{{"10.0.0.99", "1001"}, {"10.0.0.5", "anonymous"}, {"10.0.0.5", "9912"}} {
		if d := e.Admit(ip(c.src), "", c.from, time.Now()); d.Code != 403 || d.Reason != ReasonBlocked {
			t.Errorf("%v: %+v", c, d)
		}
	}
}

// Refusals are counted per trunk and reason, and a source's refusal log
// is held to one line a second.
// req: SBC-005
func TestRefusalCounters(t *testing.T) {
	e := New(rules(t))
	e.Admit(ip("10.0.0.99"), "", "1", time.Now())
	e.Admit(ip("10.9.9.9"), "", "1", time.Now())
	if e.Count("refused|pbx|blocked") != 1 || e.Count("refused||no_trunk") != 1 {
		t.Fatal(e.count)
	}
	t0 := time.Unix(50, 0)
	if !e.LogOK(ip("10.0.0.99"), t0) || e.LogOK(ip("10.0.0.99"), t0.Add(500*time.Millisecond)) || !e.LogOK(ip("10.0.0.99"), t0.Add(1100*time.Millisecond)) {
		t.Fatal("log limit")
	}
	var lines []string
	e.Collect(func(name, kind, help string, v float64, labels ...string) {
		lines = append(lines, name+strings.Join(labels, ","))
	})
	if !strings.Contains(strings.Join(lines, "\n"), "sbc_refused_totaltrunk,pbx,reason,blocked") {
		t.Fatal(lines)
	}
}

func msg(t *testing.T, raw string) *syntax.Message {
	t.Helper()
	m, err := syntax.ParseMessage([]byte(strings.ReplaceAll(raw, "\n", "\r\n")), syntax.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const invite = `INVITE sip:0212345678@10.0.0.1 SIP/2.0
Via: SIP/2.0/UDP 10.0.0.5;branch=z9hG4bK1
From: "Desk" <sip:1001@10.0.0.5>;tag=a
To: <sip:+82212345678@10.0.0.1>
Call-ID: c1
CSeq: 1 INVITE
Max-Forwards: 70
Contact: <sip:1001@10.0.0.5>
X-Internal: secret
x-internal: again
P-Charging-Vector: icid=1
X-Keep: yes
X-Debug: 1
P-Asserted-Identity: <sip:1001@10.0.0.5>
User-Agent: pbx 1.0
Content-Length: 0

`

// The strip list removes its headers (any case), the allow list keeps only
// those and the mandatory ones, and mandatory headers may not be listed.
// req: SBC-006
func TestNormalizeIn(t *testing.T) {
	r := rules(t)
	e := New(r)
	m := msg(t, invite)
	if n := e.NormalizeIn(r.Trunk("pbx"), m); n != 3 {
		t.Fatalf("stripped %d", n)
	}
	if _, ok := m.Headers.Get("X-Internal"); ok {
		t.Fatal("X-Internal kept")
	}
	m2 := msg(t, invite)
	e.NormalizeIn(r.Trunk("partner"), m2)
	for _, h := range []string{"Via", "From", "To", "Call-ID", "CSeq", "Max-Forwards", "Contact", "Content-Length", "X-Keep"} {
		if _, ok := m2.Headers.Get(h); !ok {
			t.Errorf("%s removed", h)
		}
	}
	for _, h := range []string{"X-Debug", "User-Agent", "P-Asserted-Identity"} {
		if _, ok := m2.Headers.Get(h); ok {
			t.Errorf("%s kept", h)
		}
	}
	if _, err := Parse([]byte(`{"trunks": [{"name": "x", "headers_in": {"strip": ["Via"]}}]}`)); err == nil {
		t.Fatal("stripping Via accepted")
	}
}

// Outbound: the strip list goes, passed header pairs are filtered, and
// User-Agent / Server follow the trunk (replace or remove).
// req: SBC-007, SBC-008
func TestStripOut(t *testing.T) {
	r := rules(t)
	e := New(r)
	m := msg(t, invite)
	e.StripOut(r.Trunk("pbx"), m)
	if _, ok := m.Headers.Get("X-Debug"); ok {
		t.Fatal("X-Debug kept")
	}
	if v, _ := m.Headers.Get("User-Agent"); v != "edge" {
		t.Fatalf("User-Agent %q", v)
	}
	m2 := msg(t, invite)
	e.StripOut(r.Trunk("partner"), m2)
	if _, ok := m2.Headers.Get("User-Agent"); ok {
		t.Fatal("User-Agent kept")
	}
	resp := msg(t, "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 10.0.0.5;branch=z9hG4bK1\nFrom: <sip:a@b>;tag=1\nTo: <sip:c@d>;tag=2\nCall-ID: c\nCSeq: 1 INVITE\nServer: inner 2.0\nContent-Length: 0\n\n")
	e.StripOut(r.Trunk("pbx"), resp)
	if v, _ := resp.Headers.Get("Server"); v != "edge" {
		t.Fatalf("Server %q", v)
	}
	got := e.StripOutPairs(r.Trunk("pbx"), [][2]string{{"x-debug", "1"}, {"X-Keep", "2"}})
	if len(got) != 1 || got[0][0] != "X-Keep" {
		t.Fatal(got)
	}
}

// Removed headers are counted per trunk.
// req: SBC-009
func TestStrippedCounter(t *testing.T) {
	r := rules(t)
	e := New(r)
	e.NormalizeIn(r.Trunk("pbx"), msg(t, invite))
	e.StripOut(r.Trunk("pbx"), msg(t, invite))
	if e.Count("stripped|pbx") != 4 {
		t.Fatal(e.Count("stripped|pbx"))
	}
}

// Number rules: per field, first match only, both directions; an unsafe
// result is not applied and is counted; each hit is counted per rule.
// req: SBC-010, SBC-011, SBC-012, SBC-013, SBC-026
func TestTranslate(t *testing.T) {
	r := rules(t)
	e := New(r)
	pbx := r.Trunk("pbx")
	m := msg(t, invite)
	ch := e.Translate(pbx, In, m)
	if m.RequestURI.User != "+82212345678" || len(ch) != 2 {
		t.Fatalf("%s %v", m.RequestURI.User, ch)
	}
	if f, _ := m.From(); f.URI.User != "ext-1001" || f.Tag() != "a" || f.DisplayName != "Desk" {
		t.Fatalf("from %+v", f)
	}
	if e.Count("rule|pbx|in|1") != 1 || e.Count("rule|pbx|in|2") != 0 {
		t.Fatal("rule counters", e.count)
	}
	out := msg(t, invite)
	ch = e.Translate(pbx, Out, out)
	if to, _ := out.To(); to.URI.User != "0212345678" || len(ch) != 1 {
		t.Fatalf("to %+v %v", to, ch)
	}
	if pai, _ := out.Headers.Get("P-Asserted-Identity"); !strings.Contains(pai, "sip:1001@") {
		t.Fatalf("unsafe PAI applied: %s", pai)
	}
	if e.Count("number_refused|pbx") != 1 {
		t.Fatal("refused counter")
	}
	for _, bad := range []string{"", "a b", strings.Repeat("1", 33), "1;x"} {
		if SafeUser(bad) {
			t.Errorf("SafeUser(%q)", bad)
		}
	}
}

// Rule file errors are named; a reload that fails keeps the old rules; a
// call admitted before a reload keeps its trunk.
// req: SBC-023, SBC-024, SBC-025
func TestRuleFile(t *testing.T) {
	for _, bad := range []string{
		`{"trunks": [{"name": "a", "nope": 1}]}`,
		`{"trunks": [{"name": "a", "sources": ["10.0.0.0/33"]}]}`,
		`{"trunks": [{"name": "a", "block_from": ["("]}]}`,
		`{"trunks": [{"name": "a"}, {"name": "a"}]}`,
		`{"trunks": [{"name": "a b"}]}`,
		`{"default": "b", "trunks": [{"name": "a"}]}`,
		`{"trunks": [{"name": "a", "srtp": "maybe"}]}`,
		`{"trunks": [{"name": "a", "numbers_in": [{"field": "cc", "match": "x", "replace": "y"}]}]}`,
		`{"trunks": [{"name": "a", "headers_in": {"allow": ["X"], "strip": ["Y"]}}]}`,
		`{"trunks": [{"name": "a", "max_calls": -1}]}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(path, []byte(rulesJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(nil)
	if e.Enabled() {
		t.Fatal("enabled with no rules")
	}
	if err := e.Reload(path); err != nil {
		t.Fatal(err)
	}
	d := e.Admit(ip("10.0.0.5"), "", "1001", time.Now())
	before := e.Rules()
	_ = os.WriteFile(path, []byte(`{"trunks": [`), 0o600)
	if err := e.Reload(path); err == nil || e.Rules() != before {
		t.Fatal("bad reload replaced the rules")
	}
	_ = os.WriteFile(path, []byte(`{"trunks": [{"name": "pbx", "sources": ["10.0.0.0/24"], "codecs": ["PCMU"]}]}`), 0o600)
	if err := e.Reload(path); err != nil || e.Rules() == before {
		t.Fatal("good reload kept the old rules", err)
	}
	if !d.Trunk.CodecAllowed("PCMA") || d.Trunk.CodecAllowed("PCMU") {
		t.Fatal("the admitted call's trunk changed with the reload")
	}
	if !e.Rules().Trunk("pbx").CodecAllowed("pcmu") {
		t.Fatal("new rules not in force")
	}
	if e.Count("reloads") != 2 || e.Count("reload_failed") != 1 {
		t.Fatal(e.count)
	}
}

// Tokens open with their sealer only: not after a change, nor with a new
// sealer (a restart).
// req: SBC-018
func TestSealer(t *testing.T) {
	s, _ := NewSealer()
	tok := s.Seal([]string{"<sip:10.0.0.1;lr>", "<sip:10.0.0.2;lr>"})
	if strings.ContainsAny(tok, "=+/;") {
		t.Fatalf("token not URI-safe: %s", tok)
	}
	v, err := s.Open(tok)
	if err != nil || len(v) != 2 || v[1] != "<sip:10.0.0.2;lr>" {
		t.Fatal(v, err)
	}
	bad := []byte(tok)
	bad[len(bad)/2] ^= 1
	if _, err := s.Open(string(bad)); err == nil {
		t.Fatal("changed token opened")
	}
	s2, _ := NewSealer()
	if _, err := s2.Open(tok); err == nil {
		t.Fatal("token opened after a restart")
	}
}

// A key file the nodes share: two sealers on it open each other's tokens
// (a restart, another node); a token sealed before the key was replaced
// opens while the old key is the second line; a file readable by others,
// or a bad line, is refused and a failed reload keeps the keys.
// req: SBC-018
func TestSealerKeyFile(t *testing.T) {
	dir := t.TempDir()
	k1, k2 := strings.Repeat("11", 32), strings.Repeat("22", 32)
	path := filepath.Join(dir, "hide.key")
	write := func(body string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(path, mode)
	}
	write("# topology key\n"+k1+"\n", 0o600)
	a, err := LoadSealer(path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadSealer(path)
	tok := a.Seal([]string{"<sip:10.0.0.1;lr>"})
	if v, err := b.Open(tok); err != nil || v[0] != "<sip:10.0.0.1;lr>" {
		t.Fatalf("other node: %v %v", v, err)
	}
	write(k2+"\n"+k1+"\n", 0o600) // a new key; the old one still opens
	if err := b.Reload(path); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(tok); err != nil {
		t.Fatalf("old token after the replacement: %v", err)
	}
	if _, err := a.Open(b.Seal([]string{"x"})); err == nil {
		t.Fatal("a node without the new key opened a new token")
	}
	write(k2+"\n", 0o600) // the old key retired
	_ = b.Reload(path)
	if _, err := b.Open(tok); err == nil {
		t.Fatal("token of a retired key opened")
	}
	write(k1+"\n", 0o644)
	if _, err := LoadSealer(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("readable key file: %v", err)
	}
	write("zz\n", 0o600)
	if err := b.Reload(path); err == nil {
		t.Fatal("bad line accepted")
	}
	if _, err := b.Open(b.Seal([]string{"x"})); err != nil {
		t.Fatal("keys lost on a failed reload")
	}
	write(k1+"\n"+k2+"\n"+k1+"\n", 0o600)
	if _, err := LoadSealer(path); err == nil {
		t.Fatal("three keys accepted")
	}
}

// In a proxy the slot gauge says what it counts: INVITEs in progress.
// req: SBC-002
func TestPendingGaugeName(t *testing.T) {
	r, _ := Parse([]byte(`{"trunks":[{"name":"a","sources":["10.0.0.0/8"],"max_calls":1}]}`))
	for _, c := range []struct {
		pending bool
		name    string
	}{{false, "sbc_calls"}, {true, "sbc_pending_invites"}} {
		e := New(r)
		e.Pending = c.pending
		e.Admit(netip.MustParseAddr("10.0.0.1"), "", "u", time.Now())
		seen := false
		e.Collect(func(name, _, _ string, v float64, _ ...string) {
			if name == c.name && v == 1 {
				seen = true
			}
		})
		if !seen {
			t.Fatalf("no %s", c.name)
		}
	}
}

// Profiles: built-in generic (the default) and asterisk, file profiles on a
// base, refused values and names; the codec order puts listed ones first.
// req: CMP-002, CMP-007, CMP-009
func TestProfiles(t *testing.T) {
	r, err := Parse([]byte(`{"profiles": {"a": {"base": "asterisk", "dtmf": "info"}, "b": {"base": "a", "codec_order": ["PCMA"]}},
	  "trunks": [{"name": "x", "sources": ["10.0.0.0/8"], "profile": "b"}, {"name": "y", "sources": ["10.1.0.0/16"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	x, y := r.Trunk("x").Prof, r.Trunk("y").Prof
	if x.DTMF != "info" || x.CallerID != "pai+rpid" || x.SessionExpires != 1800 || x.CodecOrder[0] != "PCMA" || y != Generic || ProfileOf(nil) != Generic {
		t.Fatalf("x %+v y %+v", x, y)
	}
	if got := x.OrderCodecs([]string{"PCMU", "G729", "PCMA"}); strings.Join(got, ",") != "PCMA,PCMU,G729" {
		t.Fatal(got)
	}
	// the freeswitch profile (CMP-009)
	fr, err := Parse([]byte(`{"trunks": [{"name": "fs", "sources": ["10.2.0.0/16"], "profile": "freeswitch"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if f := fr.Trunk("fs").Prof; f != FreeSWITCH || f.Rel100 != "supported" || f.CallerID != "pai" || f.SessionExpires != 1800 || f.Refresher != "uac" || f.DTMF != "rfc4733" {
		t.Fatalf("freeswitch %+v", f)
	}
	for _, bad := range []string{
		`{"trunks": [{"name": "x", "sources": ["10.0.0.0/8"], "profile": "nope"}]}`,
		`{"profiles": {"a": {"dtmf": "inband"}}, "trunks": [{"name": "t", "sources": ["10.9.0.0/16"]}]}`,
		`{"profiles": {"a": {"session_expires": 30}}, "trunks": [{"name": "t", "sources": ["10.9.0.0/16"]}]}`,
		`{"profiles": {"a": {"base": "b"}, "b": {"base": "a"}}, "trunks": [{"name": "t", "sources": ["10.9.0.0/16"]}]}`,
		`{"profiles": {"a": {"refresher": "both"}}, "trunks": [{"name": "t", "sources": ["10.9.0.0/16"]}]}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
