package ua

// INFO inside a dialog (RFC 6086, M5 F10 CMP-004): some equipment sends
// DTMF as INFO with an application/dtmf-relay body instead of RFC 4733
// packets. The application gets each INFO and answers it; we send INFO the
// same way. Info packages (Info-Package, Recv-Info) are not negotiated: the
// legacy use without them is what such equipment does (RFC 6086 §9).

import (
	"errors"
	"strconv"
	"strings"

	"sipstack/syntax"
	"sipstack/transaction"
	"sipstack/transport"
)

// InfoHandler is an application that takes INFO in a dialog. It returns
// the final status (200 when it used it, 415 for a body it does not read).
// Without it INFO gets 405 (or 501 when INFO is not in Known).
type InfoHandler interface {
	OnInfo(d *Dialog, req *syntax.Message) int
}

func (s *Server) onInfo(tx transaction.ServerTx, req *syntax.Message) {
	h, ok := s.app.(InfoHandler)
	if !ok {
		s.onOther(tx, req)
		return
	}
	d := s.lookup(req)
	if d == nil || d.State != Confirmed {
		s.Stats.NoDialog.Add(1)
		s.reply(tx, req, 481)
		return
	}
	cs, err := req.CSeq()
	if err != nil || !d.acceptCSeq(cs.Num) {
		s.Stats.LowCSeq.Add(1)
		s.reply(tx, req, 500)
		return
	}
	code := h.OnInfo(d, req)
	if code < 200 || code > 699 {
		code = 200
	}
	if code == 415 {
		s.reply(tx, req, code, "Accept", "application/dtmf-relay")
		return
	}
	s.reply(tx, req, code)
}

// SendInfo sends INFO in d with body of contentType (no answer is waited
// for: a lost INFO is a lost digit, as a lost RFC 4733 packet would be).
// Call it on the shard goroutine.
func (s *Server) SendInfo(d *Dialog, contentType string, body []byte) error {
	own := s.ownerOf(d)
	if d == nil || d.State != Confirmed || !own.ownerReady(d) {
		return ErrDialogEnded
	}
	req, err := d.NewRequest("INFO")
	if err != nil {
		return err
	}
	req.Headers.Set("Content-Type", contentType)
	req.Body = body
	return own.ownerSend(d, req, infoTU{})
}

type infoTU struct{}

func (infoTU) OnRequest(transaction.ServerTx, *syntax.Message)  {}
func (infoTU) OnResponse(transaction.ClientTx, *syntax.Message) {}
func (infoTU) OnTimeout(transaction.Tx)                         {}
func (infoTU) OnTransportError(transaction.Tx, error)           {}
func (infoTU) OnTerminated(transaction.Tx)                      {}
func (infoTU) OnStray(transport.Inbound)                        {}

// DTMFRelay is the content type of DTMF in INFO (de facto, Cisco).
const DTMFRelay = "application/dtmf-relay"

// ErrNoDigit: a dtmf-relay body without a valid Signal.
var ErrNoDigit = errors.New("ua: no DTMF signal in the INFO body")

// ParseDTMFRelay reads "Signal=5\r\nDuration=160" and gives the digit
// (0-9, *, #, A-D; 10 is *, 11 is #) and the duration in ms (default 100).
func ParseDTMFRelay(body []byte) (byte, int, error) {
	var sig string
	dur := 100
	for _, ln := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "signal":
			sig = v
		case "duration":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 10000 {
				dur = n
			}
		}
	}
	switch {
	case sig == "10":
		return '*', dur, nil
	case sig == "11":
		return '#', dur, nil
	case len(sig) == 1 && strings.ContainsRune("0123456789*#ABCDabcd", rune(sig[0])):
		return strings.ToUpper(sig)[0], dur, nil
	}
	return 0, 0, ErrNoDigit
}

// DTMFRelayBody is the INFO body for digit d lasting ms.
func DTMFRelayBody(d byte, ms int) []byte {
	return []byte("Signal=" + string(d) + "\r\nDuration=" + strconv.Itoa(ms) + "\r\n")
}
