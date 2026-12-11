package ua

import (
	"errors"

	"sipstack/sdp"
	"sipstack/syntax"
	"sipstack/transaction"
)

// The answering side of requests inside a dialog that carry an offer
// (re-INVITE, UPDATE): what both do the same way lives here once, so a fix
// reaches both (design review D12).

// answerOffer takes the peer's offer off into n and answers it through
// accept, or rejects: 491 or 500 + Retry-After when an offer is already in
// flight (OAN-010, UPD-005), 488 when nothing in it is acceptable (OAN-008,
// UPD-006). The negotiator is rolled back when no answer went out.
func answerOffer(off *sdp.Session, n *sdp.Negotiator, caps sdp.Caps, accept func(ct string, body []byte) error, reject func(code int, hdrs ...string) error) error {
	err := n.ReceiveOffer(off)
	if errors.Is(err, sdp.ErrOfferPending) {
		return rejectConflict(n, reject)
	}
	if err == nil {
		var ans *sdp.Session
		if ans, err = sdp.Answer(off, caps.KeepRole(n.Local(), n.Remote()), 0, 0); err == nil { // DTL-003
			if err = n.SendAnswer(ans); err == nil {
				return accept(SDPType, ans.Bytes())
			}
		}
		n.Rollback()
	}
	return rejectWith(err, reject)
}

// rejectConflict answers an offer that crosses one in flight (glare 491, or
// 500 with Retry-After when ours is the one that waits).
func rejectConflict(n *sdp.Negotiator, reject func(code int, hdrs ...string) error) error {
	code := n.ConflictStatus()
	if code == 500 {
		return reject(500, "Retry-After", "3")
	}
	return reject(code)
}

// rejectWith rejects with the code for err and returns err (or the reject's
// own error when that fails).
func rejectWith(err error, reject func(code int, hdrs ...string) error) error {
	if rerr := reject(rejectCode(err)); rerr != nil {
		return rerr
	}
	return err
}

// respondFinal sends a 3xx-6xx to req with extra header pairs.
func respondFinal(tx transaction.ServerTx, req *syntax.Message, code int, hdrs []string) error {
	if code < 300 || code > 699 {
		return errors.New("ua: Reject needs a 3xx-6xx code")
	}
	resp := syntax.NewResponse(req, code, "")
	for i := 0; i+1 < len(hdrs); i += 2 {
		resp.Headers.Add(hdrs[i], hdrs[i+1])
	}
	addAccept(resp, code)
	return tx.Respond(resp)
}
