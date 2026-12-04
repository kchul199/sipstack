package ua

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"sipstack/syntax"
	"sipstack/transport"
)

// maxRedirects bounds the 3xx a call follows (UAC-019).
const maxRedirects = 3

// redirect follows a 3xx to our INVITE (RFC 3261 §8.1.3.4, UAC-018): the
// same call (Call-ID, From tag) goes to the answer's Contacts, highest q
// first, as a new transaction. URIs tried before, a sips target turned sip
// (RFC 3261 §26.4) and Contacts we cannot reach are skipped; after
// maxRedirects, or with nothing left, the 3xx stands (UAC-019).
func (u *UAC) redirect(c *OutCall, resp *syntax.Message) bool {
	if c.opts.NoRedirect || c.redirects >= maxRedirects {
		return false
	}
	cs, err := resp.Contact()
	if err != nil {
		return false
	}
	sort.SliceStable(cs, func(i, j int) bool { return qOf(cs[i]) > qOf(cs[j]) })
	cur, _ := syntax.ParseURI(c.opts.Target)
	if c.tried == nil {
		c.tried = map[string]bool{uriKey(cur): true}
	}
	for _, na := range cs {
		if na.Star || c.tried[uriKey(na.URI)] || (cur.Scheme == "sips" && na.URI.Scheme != "sips") {
			continue
		}
		c.tried[uriKey(na.URI)] = true
		if u.follow(c, na.URI) {
			return true
		}
	}
	return false
}

// follow sends the INVITE to uri: an address literal directly, a name
// through the Locator.
func (u *UAC) follow(c *OutCall, uri syntax.URI) bool {
	if c.opts.To == "" {
		c.opts.To = c.opts.Target // the To stays the first target's (RFC 3261 §8.1.3.4)
	}
	proto := ProtoOfURI(uri)
	if proto == transport.ProtoTLS && !u.cfg.TLS || proto == transport.ProtoWS {
		return false
	}
	addr, err := netip.ParseAddr(strings.Trim(uri.Host, "[]"))
	if err != nil && u.cfg.Locator == nil {
		return false
	}
	c.redirects++
	u.Stats.Redirected.Add(1)
	c.opts.Target = uri.String()
	c.targets, c.tgt = nil, 0
	if err != nil { // a name: find it, then start (RSV)
		delete(u.calls, c.ref.Branch)
		u.endEarly(c)
		stopT(&c.ringT)
		c.cseq++
		c.opts.NextHop = netip.AddrPort{}
		return c.d.locate(u, c) == nil
	}
	port := uri.Port
	if port == 0 {
		port = 5060
		if proto == transport.ProtoTLS {
			port = 5061
		}
	}
	c.opts.NextHop = netip.AddrPortFrom(addr, uint16(port))
	c.hop = transport.Addr{Remote: c.opts.NextHop, Proto: proto, Name: domainOf(uri)}
	return u.resendInvite(c)
}

func qOf(na syntax.NameAddr) float64 {
	for _, p := range na.Params {
		if strings.EqualFold(p.Name, "q") {
			if q, err := strconv.ParseFloat(p.Value, 64); err == nil {
				return q
			}
		}
	}
	return 1
}

// uriKey compares Contacts the way loops matter: scheme, user, host, port.
func uriKey(u syntax.URI) string {
	return strings.ToLower(u.Scheme) + ":" + u.User + "@" + strings.ToLower(u.Host) + ":" + strconv.Itoa(u.Port)
}

// Q850 is the Q.850 cause the final failure of the INVITE carried in its
// Reason header (RFC 3326), 0 without one (RSN-001).
func (c *OutCall) Q850() int { return c.q850 }
