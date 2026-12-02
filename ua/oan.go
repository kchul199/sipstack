package ua

import (
	"errors"
	"strings"

	"sipstack/sdp"
	"sipstack/syntax"
)

// Offer/answer glue between SDP bodies and the call objects (OAN-*).

// SDPType is the Content-Type of an SDP body.
const SDPType = "application/sdp"

// ErrNotSDP: the body has another Content-Type.
var ErrNotSDP = errors.New("ua: body is not application/sdp")

// BodyOffer parses the SDP body of m. It returns (nil, nil) when m has no body.
// A body of another type gives ErrNotSDP, a malformed one the sdp error.
func BodyOffer(m *syntax.Message) (*sdp.Session, error) {
	ct, _ := m.Headers.Get("Content-Type")
	if len(m.Body) == 0 {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), SDPType) {
			return nil, ErrEmptySDP // announced but missing (OAN-011)
		}
		return nil, nil
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	if !strings.EqualFold(strings.TrimSpace(ct), SDPType) {
		return nil, ErrNotSDP
	}
	return sdp.Parse(m.Body, sdp.Limits{})
}

// ErrEmptySDP: Content-Type says application/sdp but there is no body.
var ErrEmptySDP = errors.New("ua: application/sdp without a body")

// rejectCode maps a parse or negotiation failure to a status (OAN-003):
// 415 for a foreign body, 488 for no common codec, 400 for a broken SDP.
func rejectCode(err error) int {
	switch {
	case errors.Is(err, ErrNotSDP):
		return 415
	case errors.Is(err, sdp.ErrNoCommonCodec):
		return 488
	}
	return 400
}

// Session sends 183 Session Progress with our answer to the offer, for early
// media (OAN-006). The same Negotiator is then used by AcceptSDP, which repeats
// that answer in the 200 instead of negotiating again.
func (c *Call) Session(n *sdp.Negotiator, caps sdp.Caps) error {
	if c.final {
		return errors.New("ua: call already answered")
	}
	off, err := c.Offer()
	if err == nil && off == nil {
		err = errors.New("ua: no offer to answer")
	}
	var ans *sdp.Session
	if err == nil {
		if err = n.ReceiveOffer(off); err == nil {
			if ans, err = sdp.Answer(off, caps, 0, 0); err == nil {
				err = n.SendAnswer(ans)
			} else {
				n.Rollback()
			}
		}
	}
	if err != nil {
		if rerr := c.Reject(rejectCode(err)); rerr != nil {
			return rerr
		}
		return err
	}
	c.early = ans
	r := c.response(183)
	r.Headers.Add("Contact", "<"+c.srv.cfg.Contact+">")
	r.Headers.Add("Content-Type", SDPType)
	r.Body = ans.Bytes()
	return c.tx.Respond(r)
}

// Offer returns the offer in the INVITE: nil for a delayed offer (no body).
func (c *Call) Offer() (*sdp.Session, error) { return BodyOffer(c.Req) }

// AcceptSDP answers the INVITE with 200 and an SDP from caps (OAN-002, OAN-003).
// With an offer in the INVITE the body is our answer. Without one (delayed offer)
// the body is our offer, and the answer must come in the ACK: pass it to
// n.ReceiveAnswer from Config.OnACK (OAN-007). A bad body is rejected with
// 400, 415 or 488 here and the error is returned too. n keeps the state.
func (c *Call) AcceptSDP(n *sdp.Negotiator, caps sdp.Caps) (*Dialog, error) {
	if c.final {
		return nil, errors.New("ua: call already answered")
	}
	if c.early != nil { // 183 carried the answer already; 200 repeats it
		return c.Accept(SDPType, c.early.Bytes())
	}
	off, err := c.Offer()
	if err == nil && off != nil {
		err = n.ReceiveOffer(off)
	}
	var body *sdp.Session
	if err == nil {
		if off != nil {
			body, err = sdp.Answer(off, caps, 0, 0)
			if err == nil {
				err = n.SendAnswer(body)
			} else {
				n.Rollback()
			}
		} else {
			body = sdp.NewOffer(caps, 0, 0)
			err = n.SendOffer(body)
		}
	}
	if err != nil {
		if rerr := c.Reject(rejectCode(err)); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return c.Accept(SDPType, body.Bytes())
}

// Offer returns the offer in the re-INVITE: nil when it has no body.
func (r *Reinvite) Offer() (*sdp.Session, error) { return BodyOffer(r.Req) }

// AcceptSDP answers the re-INVITE like Call.AcceptSDP, with 491 or 500 when an
// offer is already in flight (OAN-010) and 488 when nothing in the offer is
// acceptable; the old session then stays in force (OAN-008, UAS-018).
func (r *Reinvite) AcceptSDP(n *sdp.Negotiator, caps sdp.Caps) error {
	off, err := r.Offer()
	if err == nil {
		if off == nil {
			if n.Pending() {
				return r.rejectConflict(n)
			}
			body := sdp.NewOffer(caps, 0, 0)
			if err = n.SendOffer(body); err == nil {
				return r.Accept(SDPType, body.Bytes())
			}
		} else if err = n.ReceiveOffer(off); errors.Is(err, sdp.ErrOfferPending) {
			return r.rejectConflict(n)
		} else if err == nil {
			var ans *sdp.Session
			if ans, err = sdp.Answer(off, caps, 0, 0); err == nil {
				if err = n.SendAnswer(ans); err == nil {
					return r.Accept(SDPType, ans.Bytes())
				}
			}
			n.Rollback()
		}
	}
	if rerr := r.Reject(rejectCode(err)); rerr != nil {
		return rerr
	}
	return err
}

func (r *Reinvite) rejectConflict(n *sdp.Negotiator) error {
	code := n.ConflictStatus()
	if code == 500 {
		return r.Reject(500, "Retry-After", "3")
	}
	return r.Reject(code)
}

// SetOffer puts our offer, numbered by n, into the INVITE (OAN-001).
func (o *InviteOpts) SetOffer(n *sdp.Negotiator, caps sdp.Caps) error {
	s := sdp.NewOffer(caps, 0, 0)
	if err := n.SendOffer(s); err != nil {
		return err
	}
	o.ContentType, o.Body = SDPType, s.Bytes()
	return nil
}

// SetOffer puts our offer into a re-INVITE. For a hold, build it from
// sdp.Hold(n.Local()) and pass it here with SetSession.
func (o *ReinviteOpts) SetOffer(n *sdp.Negotiator, caps sdp.Caps) error {
	return o.SetSession(n, sdp.NewOffer(caps, 0, 0))
}

// SetSession sends s, which the caller built (a hold or a resume), as the offer.
func (o *ReinviteOpts) SetSession(n *sdp.Negotiator, s *sdp.Session) error {
	if err := n.SendOffer(s); err != nil {
		return err
	}
	o.ContentType, o.Body = SDPType, s.Bytes()
	return nil
}

// TakeAnswer reads the answer in a 2xx (or in a reliable 183) and completes the
// negotiation. A 2xx without an answer, or a bad one, rolls the offer back and
// returns the error: the caller should keep the old media (a re-INVITE) or end
// the call (the first INVITE).
func TakeAnswer(n *sdp.Negotiator, resp *syntax.Message) (*sdp.Session, error) {
	ans, err := BodyOffer(resp)
	if err == nil && ans == nil {
		err = errors.New("ua: answer missing")
	}
	if err == nil {
		err = n.ReceiveAnswer(ans)
	}
	if err != nil {
		n.Rollback()
		return nil, err
	}
	return ans, nil
}
