package ua

import (
	"strconv"

	"sipstack/auth"
	"sipstack/syntax"
)

// challengeHeader is the header of a 401 or 407 that carries the challenge.
func challengeHeader(code int) string {
	if code == 407 {
		return "Proxy-Authenticate"
	}
	return "WWW-Authenticate"
}

// responseHeader is the request header that answers a challenge header.
func responseHeader(challenge string) string {
	if challenge == "Proxy-Authenticate" {
		return "Proxy-Authorization"
	}
	return "Authorization"
}

// pickChallenge returns the strongest supported Digest challenge among the
// header lines (RFC 8760 §2.4), or false.
func pickChallenge(resp *syntax.Message, hdr string) (auth.Challenge, bool) {
	var best auth.Challenge
	bestPref, found := 0, false
	for _, v := range resp.Headers.Lines(hdr) {
		ch, err := auth.ParseChallenge(v)
		if err != nil {
			continue
		}
		if p := auth.Preference(ch.Algorithm); p > bestPref {
			best, bestPref, found = ch, p, true
		}
	}
	return best, found
}

// authFail ends the call with the 401/407 and says why (AUT-008, AUT-009).
func (u *UAC) authFail(c *OutCall, resp *syntax.Message, why string) {
	u.Stats.AuthFailed.Add(1)
	delete(u.calls, c.ref.Branch)
	u.fail(c, resp.StatusCode, strconv.Itoa(resp.StatusCode)+" "+why)
}

// retryAuth answers a 401/407 for the INVITE of c by sending it again with the
// same Call-ID and From tag, CSeq + 1 and an Authorization header (UAC-009).
// It returns true when the call went on (resent or already failed here).
//
// The resend happens only when it can change the outcome: the first challenge
// of a realm, or a challenge with stale=true (AUT-007). A repeated challenge
// after we sent credentials means they were refused, so the call fails with
// no resend. AuthMaxRetries is the hard cap (AUT-009).
func (u *UAC) retryAuth(c *OutCall, resp *syntax.Message) bool {
	if u.cfg.Credentials == nil {
		return false // behaves like any other failure: OnFailed(401)
	}
	hdr := challengeHeader(resp.StatusCode)
	ch, ok := pickChallenge(resp, hdr)
	if !ok {
		u.authFail(c, resp, "no usable challenge")
		return true
	}
	old := c.sess[hdr]
	if old != nil && old.Challenge.Realm == ch.Realm && !ch.Stale {
		u.authFail(c, resp, "credentials rejected")
		return true
	}
	if c.authTry >= u.cfg.AuthMaxRetries {
		u.authFail(c, resp, "too many authentication retries")
		return true
	}
	user := u.authUser(c)
	secret, ok := u.cfg.Credentials.Lookup(ch.Realm, user)
	if !ok {
		u.authFail(c, resp, "no credentials for realm")
		return true
	}
	if old != nil && old.Challenge.Realm == ch.Realm {
		old.Update(ch)
	} else {
		if c.sess == nil {
			c.sess = map[string]*auth.Session{}
		}
		c.sess[hdr] = auth.NewSession(user, secret, ch)
	}
	c.authTry++
	if !u.resendInvite(c) {
		return true
	}
	u.Stats.AuthRetry.Add(1)
	return true
}

// resendInvite sends the INVITE of c again with the next CSeq (after a 401,
// 407 or 422). It reports whether it was sent; otherwise the call has failed.
func (u *UAC) resendInvite(c *OutCall) bool {
	c.cseq++
	req, err := u.buildInvite(c)
	if err != nil {
		u.fail(c, 0, err.Error())
		return false
	}
	delete(u.calls, c.ref.Branch)
	u.endEarly(c)
	c.Req = req
	ref, err := u.cl.SendRef(req, c.opts.NextHop, u)
	if err != nil {
		u.fail(c, 0, err.Error())
		return false
	}
	c.ref, c.state = ref, CallCalling
	u.calls[ref.Branch] = c
	u.refresh()
	return true
}

// authUser is the user name credentials are looked up for.
func (u *UAC) authUser(c *OutCall) string {
	if c.opts.AuthUser != "" {
		return c.opts.AuthUser
	}
	if f, err := syntax.ParseURI(c.opts.From); err == nil {
		return f.User
	}
	return ""
}

// addAuth gives an in-dialog request the credentials the call already used
// for its INVITE, so a server that remembers the nonce need not challenge it
// again (UAC-017). Dialogs of incoming calls have none.
func (u *UAC) addAuth(d *Dialog, req *syntax.Message) {
	if d.call == nil {
		return
	}
	uri := req.RequestURI.String()
	for hdr, s := range d.call.sess {
		if v, err := s.Authorization(string(req.Method), uri); err == nil {
			req.Headers.Add(responseHeader(hdr), v)
		}
	}
}

// refreshAuth answers a 401/407 for a re-INVITE or BYE of dialog d: it updates
// the call's sessions and returns true when the request should go out again
// with a new CSeq (UAC-017). tries is the number of resends of this request so
// far. It returns false, and the 401/407 stays the result, when there is no
// credential provider, the dialog is not ours, the challenge is unusable, the
// same nonce was refused after we sent credentials, the cap is reached or
// there are no credentials for the realm.
//
// The refusal test differs from the INVITE's: the credentials of the INVITE
// are sent proactively, so only a non-stale challenge with the nonce we just
// used means "refused"; a new nonce, or stale=true, is a normal renewal.
func (u *UAC) refreshAuth(d *Dialog, resp *syntax.Message, tries int) bool {
	c := d.call
	if c == nil || u.cfg.Credentials == nil {
		return false
	}
	fail := func() bool { u.Stats.AuthFailed.Add(1); return false }
	hdr := challengeHeader(resp.StatusCode)
	ch, ok := pickChallenge(resp, hdr)
	if !ok {
		return fail()
	}
	old := c.sess[hdr]
	if old != nil && old.Challenge.Realm == ch.Realm && !ch.Stale && old.Challenge.Nonce == ch.Nonce {
		return fail()
	}
	if tries >= u.cfg.AuthMaxRetries {
		return fail()
	}
	secret, ok := u.cfg.Credentials.Lookup(ch.Realm, u.authUser(c))
	if !ok {
		return fail()
	}
	if old != nil && old.Challenge.Realm == ch.Realm {
		old.Update(ch)
	} else {
		if c.sess == nil {
			c.sess = map[string]*auth.Session{}
		}
		c.sess[hdr] = auth.NewSession(u.authUser(c), secret, ch)
	}
	u.Stats.AuthRetry.Add(1)
	return true
}
