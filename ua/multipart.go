package ua

import (
	"bytes"
	"errors"
	"strings"

	"sipstack/syntax"
)

// ErrBadMultipart: a multipart body without an SDP part, or with a broken
// boundary (SDP-021). It maps to 415 like a foreign body.
var ErrBadMultipart = errors.New("ua: multipart body without an application/sdp part")

// maxParts bounds the parts looked at in one body.
const maxParts = 8

// mediaType is the lower-case type/subtype of a Content-Type value.
func mediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// boundaryOf is the boundary parameter of a Content-Type value.
func boundaryOf(ct string) string {
	for _, p := range strings.Split(ct, ";")[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "boundary") {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// sdpPart returns the application/sdp part of a multipart/mixed body
// (RFC 5621 §3, RFC 2046 §5.1): SIP-I carries SDP beside ISUP. Only the first
// SDP part is used; a missing boundary, a missing close delimiter or no SDP
// part gives ErrBadMultipart.
func sdpPart(ct string, body []byte) ([]byte, error) {
	b := boundaryOf(ct)
	if b == "" || len(b) > 70 {
		return nil, ErrBadMultipart
	}
	delim := []byte("--" + b)
	if !bytes.Contains(body, append(append([]byte{}, delim...), '-', '-')) {
		return nil, ErrBadMultipart // never closed
	}
	parts := bytes.Split(body, delim)
	if len(parts) > maxParts+2 {
		parts = parts[:maxParts+2]
	}
	var found []byte
	for _, p := range parts[1:] { // [0] is the preamble
		if bytes.HasPrefix(p, []byte("--")) {
			break // the close delimiter
		}
		p = bytes.TrimPrefix(bytes.TrimPrefix(p, []byte("\r\n")), []byte("\n"))
		head, content, ok := bytes.Cut(p, []byte("\r\n\r\n"))
		if !ok {
			if head, content, ok = bytes.Cut(p, []byte("\n\n")); !ok {
				continue
			}
		}
		if partType(head) != SDPType {
			if required(head) {
				return nil, ErrBadMultipart // a part we must understand and do not (RFC 5621 §8.1: 415, rfc review R14, D-62)
			}
			continue
		}
		if found != nil {
			continue // only the first SDP part; the rest are still checked for handling=required
		}
		content = bytes.TrimSuffix(bytes.TrimSuffix(content, []byte("\n")), []byte("\r")) // the CRLF before the next delimiter
		if len(content) == 0 {
			return nil, ErrBadMultipart
		}
		found = content
	}
	if found == nil {
		return nil, ErrBadMultipart
	}
	return found, nil
}

// required reports a part whose Content-Disposition says handling=required
// (RFC 5621 §8.1, RFC 3204). RFC 5621's default for a part without the
// parameter is also required; we take such a part as optional, because
// SIP-I sends ISUP that way and the SDP beside it is what we need (D-62).
func required(head []byte) bool {
	for _, l := range strings.Split(string(head), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "Content-Disposition") {
			continue
		}
		for _, p := range strings.Split(v, ";")[1:] {
			pk, pv, _ := strings.Cut(p, "=")
			if strings.EqualFold(strings.TrimSpace(pk), "handling") && strings.EqualFold(strings.TrimSpace(pv), "required") {
				return true
			}
		}
	}
	return false
}

// partType is the media type in a part's headers; a part without one is
// text/plain (RFC 2046 §5.1).
func partType(head []byte) string {
	for _, l := range strings.Split(string(head), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && (strings.EqualFold(strings.TrimSpace(k), "Content-Type") || strings.TrimSpace(k) == "c") {
			return mediaType(v)
		}
	}
	return "text/plain"
}

// addAccept puts Accept: application/sdp on a 415 that lacks one, so the peer
// knows what to send instead (SDP-021, RFC 3261 §21.4.13).
func addAccept(r *syntax.Message, code int) {
	if code != 415 {
		return
	}
	if _, ok := r.Headers.Get("Accept"); !ok {
		r.Headers.Add("Accept", SDPType)
	}
}
