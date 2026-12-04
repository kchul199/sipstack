package srtp

import (
	"crypto/subtle"
	"encoding/binary"
)

// rtpHeaderLen is the length of the RTP header of p: fixed part, CSRCs and
// the extension (RFC 3550 §5.1, §5.3.1). The header stays in clear.
func rtpHeaderLen(p []byte) (int, bool) {
	if len(p) < 12 || p[0]>>6 != 2 {
		return 0, false
	}
	n := 12 + 4*int(p[0]&0x0f)
	if p[0]&0x10 != 0 {
		if len(p) < n+4 {
			return 0, false
		}
		n += 4 + 4*int(binary.BigEndian.Uint16(p[n+2:]))
	}
	if n > len(p) {
		return 0, false
	}
	return n, true
}

// estimate guesses the rollover counter of seq from the stream's state
// (RFC 3711 §3.3.1, appendix A, SRT-004).
func (s *stream) estimate(seq uint16) uint32 {
	if !s.init {
		return s.roc
	}
	if s.sl < 32768 {
		if int(seq)-int(s.sl) > 32768 {
			return s.roc - 1
		}
		return s.roc
	}
	if int(s.sl)-32768 > int(seq) {
		return s.roc + 1
	}
	return s.roc
}

// accept moves the stream state on after a packet with roc v and seq was
// accepted or sent (appendix A).
func (s *stream) accept(v uint32, seq uint16) {
	switch {
	case !s.init:
		s.init, s.roc, s.sl = true, v, seq
	case v == s.roc+1:
		s.roc, s.sl = v, seq
	case v == s.roc && seq > s.sl:
		s.sl = seq
	}
}

// replayed reports whether index was seen or is older than the window
// (RFC 3711 §3.3.2, SRT-005).
func replayed(top uint64, seen *[window / 64]uint64, index uint64, init bool) bool {
	if !init || index > top {
		return false
	}
	d := top - index
	if d >= window {
		return true
	}
	return seen[d/64]&(1<<(d%64)) != 0
}

// mark records index in the window.
func mark(top *uint64, seen *[window / 64]uint64, index uint64, init bool) {
	if !init {
		*top, *seen = index, [window / 64]uint64{1}
		return
	}
	if index > *top {
		shift(seen, index-*top)
		*top = index
		seen[0] |= 1
		return
	}
	d := *top - index
	seen[d/64] |= 1 << (d % 64)
}

// shift moves the window by n (bit i means top-i was seen).
func shift(w *[window / 64]uint64, n uint64) {
	if n >= window {
		*w = [window / 64]uint64{}
		return
	}
	for ; n >= 64; n -= 64 {
		w[1], w[0] = w[0], 0
	}
	if n > 0 {
		w[1] = w[1]<<n | w[0]>>(64-n)
		w[0] <<= n
	}
}

// ProtectRTP appends the SRTP packet of the RTP packet p to dst and returns
// it. p is not changed. dst may be p[:0] only if it has room for the tag.
func (c *Context) ProtectRTP(dst, p []byte) ([]byte, error) {
	hl, ok := rtpHeaderLen(p)
	if !ok {
		return dst, ErrShort
	}
	ssrc := binary.BigEndian.Uint32(p[8:]) //nolint:gosec // G602: rtpHeaderLen checked len(p) >= 12
	seq := binary.BigEndian.Uint16(p[2:])
	s, err := c.stream(ssrc)
	if err != nil {
		return dst, err
	}
	if err := c.use(false); err != nil {
		return dst, err
	}
	v := s.estimate(seq)
	start := len(dst)
	dst = append(dst, p...)
	out := dst[start:]
	c.xorStream(&c.rtp, ssrc, uint64(v)<<16|uint64(seq), out[hl:])
	binary.BigEndian.PutUint32(c.roc[:], v)
	t := c.tag(&c.rtp, out, c.roc[:])
	dst = append(dst, t[:c.suite.TagLen()]...)
	s.accept(v, seq)
	return dst, nil
}

// UnprotectRTP checks and decrypts the SRTP packet p, appends the RTP packet
// to dst and returns it. A packet that fails leaves the context unchanged
// (SRT-006).
func (c *Context) UnprotectRTP(dst, p []byte) ([]byte, error) {
	tl := c.suite.TagLen()
	hl, ok := rtpHeaderLen(p)
	if !ok || len(p) < hl+tl {
		return dst, ErrShort
	}
	ssrc := binary.BigEndian.Uint32(p[8:])
	seq := binary.BigEndian.Uint16(p[2:])
	s, known := c.peek(ssrc)
	v := s.estimate(seq)
	index := uint64(v)<<16 | uint64(seq)
	if replayed(s.top, &s.seen, index, s.init) {
		return dst, ErrReplay
	}
	body := p[:len(p)-tl]
	binary.BigEndian.PutUint32(c.roc[:], v)
	t := c.tag(&c.rtp, body, c.roc[:])
	if subtle.ConstantTimeCompare(t[:tl], p[len(p)-tl:]) != 1 {
		return dst, ErrAuth
	}
	if err := c.keep(ssrc, s, known); err != nil {
		return dst, err
	}
	if err := c.use(false); err != nil {
		return dst, err
	}
	start := len(dst)
	dst = append(dst, body...)
	c.xorStream(&c.rtp, ssrc, index, dst[start+hl:])
	mark(&s.top, &s.seen, index, s.init)
	s.accept(v, seq)
	return dst, nil
}

// ProtectRTCP appends the SRTCP packet of the compound RTCP packet p to dst:
// all but the first 8 bytes encrypted, then E and the 31-bit SRTCP index,
// then an 80-bit tag (RFC 3711 §3.4, SRT-007).
func (c *Context) ProtectRTCP(dst, p []byte) ([]byte, error) {
	if len(p) < 8 {
		return dst, ErrShort
	}
	ssrc := binary.BigEndian.Uint32(p[4:])
	s, err := c.stream(ssrc)
	if err != nil {
		return dst, err
	}
	if err := c.use(true); err != nil {
		return dst, err
	}
	idx := s.rtcpNext & 0x7fffffff
	s.rtcpNext++
	start := len(dst)
	dst = append(dst, p...)
	c.xorStream(&c.rtcp, ssrc, uint64(idx), dst[start+8:])
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], idx|1<<31)
	dst = append(dst, e[:]...)
	t := c.tag(&c.rtcp, dst[start:])
	return append(dst, t[:rtcpTag]...), nil
}

// UnprotectRTCP checks and decrypts the SRTCP packet p and appends the RTCP
// packet to dst. A packet without the E flag is passed in clear (RFC 3711
// §3.4 allows unencrypted SRTCP) after the tag check.
func (c *Context) UnprotectRTCP(dst, p []byte) ([]byte, error) {
	if len(p) < 8+4+rtcpTag {
		return dst, ErrShort
	}
	ssrc := binary.BigEndian.Uint32(p[4:])
	s, known := c.peek(ssrc)
	n := len(p) - rtcpTag
	t := c.tag(&c.rtcp, p[:n])
	if subtle.ConstantTimeCompare(t[:rtcpTag], p[n:]) != 1 {
		return dst, ErrAuth
	}
	ei := binary.BigEndian.Uint32(p[n-4:])
	idx := uint64(ei & 0x7fffffff)
	if replayed(uint64(s.rtcpTop), &s.rtcpWin, idx, s.rtcpOK) {
		return dst, ErrReplay
	}
	if err := c.keep(ssrc, s, known); err != nil {
		return dst, err
	}
	if err := c.use(true); err != nil {
		return dst, err
	}
	start := len(dst)
	dst = append(dst, p[:n-4]...)
	if ei&(1<<31) != 0 {
		c.xorStream(&c.rtcp, ssrc, idx, dst[start+8:])
	}
	top := uint64(s.rtcpTop)
	mark(&top, &s.rtcpWin, idx, s.rtcpOK)
	s.rtcpTop, s.rtcpOK = uint32(top), true
	return dst, nil
}
