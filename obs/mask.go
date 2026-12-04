// Package obs holds logging, masking and message dumps (design chapter 12).
// It imports only syntax and the standard library.
package obs

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"sipstack/syntax"
)

// Masker hides personal data in text that is meant for logs. Keep is the
// number of characters at the right end that stay visible; shorter values are
// hidden completely, so a short number never shows more than Keep characters.
type Masker struct{ Keep int }

// DefaultMasker keeps the last two characters.
var DefaultMasker = Masker{Keep: 2}

// Mask replaces every rune except the last Keep ones with '*'. Values of at
// most 2*Keep runes (and Keep <= 0) are hidden entirely.
func (m Masker) Mask(s string) string {
	n := utf8.RuneCountInString(s)
	keep := m.Keep
	if keep < 0 || n <= 2*keep {
		keep = 0
	}
	rs := []rune(s)
	for i := 0; i < n-keep; i++ {
		rs[i] = '*'
	}
	return string(rs)
}

var (
	// sip:user@host, sips:user:pw@host and tel:number. The user part ends at '@'.
	reSIPUser = regexp.MustCompile(`(?i)\b(sips?:)([^@\s<>"]+)@`)
	reTel     = regexp.MustCompile(`(?i)\b(tel:)([0-9+*#().\-]+)`)
	reQuoted  = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	// token display name in front of '<': Alice <sip:..>
	reTokenDN = regexp.MustCompile(`^\s*([^<>"]+?)\s*<`)
	reDigits  = regexp.MustCompile(`\+?\d{6,}`)
	reIPv4    = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
	reBracket = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\]`)
	reHost    = regexp.MustCompile(`@([A-Za-z0-9.\-_]+)`)
)

// maskURIs masks user parts and tel numbers inside a header value or line.
func (m Masker) maskURIs(s string) string {
	s = reSIPUser.ReplaceAllStringFunc(s, func(x string) string {
		g := reSIPUser.FindStringSubmatch(x)
		user, pass := g[2], ""
		if c := strings.IndexByte(user, ':'); c >= 0 {
			user, pass = user[:c], user[c:]
			pass = ":" + strings.Repeat("*", len(pass)-1) // never show a password
		}
		return g[1] + m.Mask(user) + pass + "@"
	})
	return reTel.ReplaceAllStringFunc(s, func(x string) string {
		g := reTel.FindStringSubmatch(x)
		return g[1] + m.Mask(g[2])
	})
}

// maskDisplayName masks the display name of a name-addr header value.
func (m Masker) maskDisplayName(v string) string {
	if loc := reQuoted.FindStringSubmatchIndex(v); loc != nil && strings.TrimSpace(v[:loc[0]]) == "" {
		return v[:loc[2]] + m.Mask(v[loc[2]:loc[3]]) + v[loc[3]:]
	}
	if loc := reTokenDN.FindStringSubmatchIndex(v); loc != nil {
		return v[:loc[2]] + m.Mask(v[loc[2]:loc[3]]) + v[loc[3]:]
	}
	return v
}

// headers whose whole value identifies a person or an endpoint
var wholeValue = map[string]bool{"contact": true, "p-asserted-identity": true, "p-preferred-identity": true, "remote-party-id": true, "refer-to": true, "referred-by": true, "diversion": true, "history-info": true}
var nameAddr = map[string]bool{"from": true, "to": true, "contact": true, "p-asserted-identity": true, "p-preferred-identity": true, "remote-party-id": true, "refer-to": true, "referred-by": true, "diversion": true, "reply-to": true, "p-called-party-id": true, "p-called-party": true, "p-asserted-service": false}

// structural headers are kept as they are: they carry no personal data and
// are what a log reader needs. Every other header is masked (fail closed).
var keepAsIs = map[string]bool{
	"via": true, "call-id": true, "cseq": true, "max-forwards": true, "content-length": true,
	"content-type": true, "content-encoding": true, "expires": true, "min-expires": true, "allow": true,
	"supported": true, "require": true, "proxy-require": true, "unsupported": true, "accept": true,
	"accept-encoding": true, "accept-language": true, "session-expires": true, "min-se": true,
	"timestamp": true, "date": true, "rseq": true, "rack": true, "retry-after": true, "event": true,
	"allow-events": true, "subscription-state": true, "user-agent": true, "server": true, "mime-version": true,
	"route": true, "record-route": true, "path": true, "service-route": true,
}

// secretHeaders hold credentials: only the scheme word stays.
var secretHeaders = map[string]bool{"authorization": true, "proxy-authorization": true, "authentication-info": true, "proxy-authentication-info": true}

// MaskHeaderValue masks one header value according to the header name
// (LOG-001). Names may be compact forms ("f", "t", "m") and any case.
func (m Masker) MaskHeaderValue(name, value string) string {
	ln := strings.ToLower(syntax.CanonicalName(strings.TrimSpace(name)))
	switch {
	case secretHeaders[ln]:
		f := strings.Fields(value)
		if len(f) == 0 {
			return value
		}
		return f[0] + " ***"
	case nameAddr[ln]:
		parts := splitList(value)
		for i, p := range parts {
			if wholeValue[ln] {
				parts[i] = m.maskWhole(p)
			} else {
				parts[i] = m.maskURIs(m.maskDisplayName(p))
			}
		}
		return strings.Join(parts, ",")
	case keepAsIs[ln]:
		return m.maskURIs(value) // Route and friends may carry user parts
	}
	// unknown or free-text header (Subject, X-*, ...): user parts, display names
	// and long digit runs are hidden
	v := m.maskURIs(m.maskDisplayName(value))
	return reDigits.ReplaceAllStringFunc(v, m.Mask)
}

// splitList splits a comma separated header value, ignoring commas inside
// quotes and angle brackets.
func splitList(v string) []string {
	var out []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case quoted:
			if c == '\\' {
				i++
			} else if c == '"' {
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '<':
			depth++
		case c == '>':
			if depth > 0 {
				depth--
			}
		case c == ',' && depth == 0:
			out = append(out, v[start:i])
			start = i + 1
		}
	}
	return append(out, v[start:])
}

// maskWhole masks user parts, display names and the host of every URI in the value.
func (m Masker) maskWhole(v string) string {
	lead := v[:len(v)-len(strings.TrimLeft(v, " \t"))]
	v = v[len(lead):]
	v = m.maskDisplayName(v)
	v = m.maskURIs(v)
	v = reBracket.ReplaceAllStringFunc(v, func(x string) string { return "[" + m.Mask(x[1:len(x)-1]) + "]" })
	v = reHost.ReplaceAllStringFunc(v, func(x string) string { return "@" + m.Mask(x[1:]) })
	v = reIPv4.ReplaceAllStringFunc(v, func(x string) string { return strings.Repeat("*", len(x)) })
	return lead + v
}

// MaskSDP masks the personal lines of an SDP body (LOG-001): o= user and
// address, c= address, the free-text lines s=, i=, u=, e=, p=, and addresses in
// a=candidate and a=rtcp lines. Everything else stays.
func (m Masker) MaskSDP(body string) string {
	lines := strings.Split(body, "\n")
	for i, ln := range lines {
		cr := strings.HasSuffix(ln, "\r")
		t := strings.TrimSuffix(ln, "\r")
		switch {
		case strings.HasPrefix(t, "o="):
			f := strings.Fields(t[2:])
			if len(f) >= 2 {
				f[0], f[len(f)-1] = m.Mask(f[0]), m.Mask(f[len(f)-1])
				t = "o=" + strings.Join(f, " ")
			}
		case strings.HasPrefix(t, "c="):
			f := strings.Fields(t[2:])
			if len(f) >= 1 {
				f[len(f)-1] = m.Mask(f[len(f)-1])
				t = "c=" + strings.Join(f, " ")
			}
		case len(t) > 2 && t[1] == '=' && strings.ContainsRune("siuep", rune(t[0])):
			t = t[:2] + m.Mask(t[2:])
		case strings.HasPrefix(t, "a=candidate:"):
			f := strings.Fields(t)
			if len(f) > 4 {
				f[4] = m.Mask(f[4])
				t = strings.Join(f, " ")
			}
		case strings.HasPrefix(t, "a=crypto:"):
			t = maskCryptoLine(t) // SRTP master keys never reach a log (SRT-019)
		case strings.HasPrefix(t, "a=ice-pwd:"):
			t = "a=ice-pwd:***" // the ICE password keys the checks' integrity (F9)
		case strings.HasPrefix(t, "a=rtcp:"):
			f := strings.Fields(t)
			if len(f) == 4 {
				f[3] = m.Mask(f[3])
				t = strings.Join(f, " ")
			}
		default:
			continue
		}
		if cr {
			t += "\r"
		}
		lines[i] = t
	}
	return strings.Join(lines, "\n")
}

// reInline is the key of an a=crypto line (RFC 4568 §9.1): inline: and the
// base64 that follows, up to the next '|', ';' or blank.
var reInline = regexp.MustCompile(`inline:[^|; \r\n]*`)

// maskCryptoLine hides the keys of an a=crypto line and keeps the tag,
// suite, lifetime and MKI (SRT-019).
func maskCryptoLine(t string) string { return reInline.ReplaceAllString(t, "inline:***") }

// StripKeys hides SDES keys anywhere in raw message text: raw dumps keep
// numbers for the operator who enabled them, but never key material
// (SRT-019).
func StripKeys(raw []byte) []byte {
	raw = reCrypto.ReplaceAllFunc(raw, func(b []byte) []byte { return []byte(maskCryptoLine(string(b))) })
	return reICEPwd.ReplaceAll(raw, []byte("a=ice-pwd:***"))
}

var (
	reCrypto = regexp.MustCompile(`(?m)^a=crypto:[^\r\n]*`)
	reICEPwd = regexp.MustCompile(`(?m)^a=ice-pwd:[^\r\n]*`)
)

var reUnfold = regexp.MustCompile(`\r\n[ \t]+`)

// MaskMessage returns the message text with every masking target hidden. Folded
// header lines are joined first so a fold cannot hide a value from the masker.
// A body that is not SDP is replaced by a note with its length. The input
// message is not changed.
func (m Masker) MaskMessage(msg *syntax.Message) []byte {
	text := string(msg.Bytes())
	head, body, found := strings.Cut(text, "\r\n\r\n")
	head = reUnfold.ReplaceAllString(head, " ")
	lines := strings.Split(head, "\r\n")
	ctype := ""
	for i, ln := range lines {
		if i == 0 {
			lines[i] = m.maskURIs(ln)
			continue
		}
		if k := strings.IndexByte(ln, ':'); k > 0 {
			name := strings.TrimSpace(ln[:k])
			val := ln[k+1:]
			lead := val[:len(val)-len(strings.TrimLeft(val, " \t"))]
			if strings.EqualFold(syntax.CanonicalName(name), "Content-Type") {
				ctype = strings.ToLower(strings.TrimSpace(val))
			}
			lines[i] = ln[:k+1] + lead + strings.TrimLeft(m.MaskHeaderValue(name, val[len(lead):]), "")
		} else {
			lines[i] = reDigits.ReplaceAllStringFunc(m.maskURIs(ln), m.Mask)
		}
	}
	res := strings.Join(lines, "\r\n")
	if found {
		switch {
		case body == "":
			res += "\r\n\r\n"
		case strings.HasPrefix(ctype, "application/sdp"):
			res += "\r\n\r\n" + m.MaskSDP(body)
		default:
			res += "\r\n\r\n[body of " + strconv.Itoa(len(body)) + " bytes omitted]"
		}
	}
	return []byte(res)
}
