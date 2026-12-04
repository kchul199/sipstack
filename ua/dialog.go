// Package ua is the user-agent core above the transaction layer. It holds the
// UAS side: dialogs, retransmission of the 2xx until the ACK arrives, and the
// matching of that ACK (RFC 3261 §13.3.1.4, §12). Everything here runs on one
// shard goroutine; there are no locks (design chapter 7).
package ua

import (
	"net/netip"
	"strconv"
	"strings"

	"sipstack/syntax"
	"sipstack/transport"
)

// DialogState is the state of a UAS dialog.
type DialogState int

const (
	// Accepted: the 2xx is sent and being retransmitted; no ACK yet.
	Accepted DialogState = iota + 1
	// Confirmed: the ACK arrived.
	Confirmed
	// Terminated: removed from the store.
	Terminated
	// Early: a UAC dialog made by a 1xx with a To tag, before the 2xx (DLG-001).
	Early
)

func (s DialogState) String() string {
	return [...]string{"?", "Accepted", "Confirmed", "Terminated", "Early"}[s]
}

// ID identifies a dialog on the UAS side: Call-ID, local tag (our To tag) and
// remote tag (their From tag) (DLG-004).
type ID struct {
	CallID, LocalTag, RemoteTag string
}

// Dialog is one SIP dialog, on either side. Exported fields are read-only for
// callers. The unexported state is split by role (S1-05): what every dialog
// has is here, what only the UAS or the UAC side uses is in uasSide and
// uacSide, and the in-dialog requests in flight are in usageState. The parts
// are embedded, so field names did not change.
type Dialog struct {
	ID           ID
	State        DialogState
	RemoteTarget syntax.URI // the peer's Contact (DLG-007)
	RouteSet     []string   // Record-Route, in the order of DLG-006
	ByeReason    string     // a Reason header value for our BYE (RFC 3326), e.g. a gateway shutdown
	PeerQ850     int        // the Q.850 cause of the peer's BYE (RFC 3326, RSN-001), 0 without one
	Peer         transport.Addr
	LocalURI     string // our header value (To on the UAS side, From on the UAC side), with tag
	RemoteURI    string // the peer's header value
	inviteCSeq   uint32
	localCSeq    uint32
	remoteCSeq   uint32

	uac        bool       // made by the UAC core
	sess       *sessTimer // session timer (RFC 4028), or nil
	peerUpdate bool       // the peer listed UPDATE in Allow (UPD-011)
	lastCT     string     // our latest SDP, for a refresh by re-INVITE
	lastBody   []byte

	uasSide
	uacSide
	usageState
}

// uasSide is the state only a dialog of an incoming call uses.
type uasSide struct {
	reported bool            // the app was told the dialog ended
	resp     *syntax.Message // the 2xx being retransmitted until the ACK
	ival     int64           // current retransmission interval (ns)
	rt       timer
	giveUp   timer
	retx     int
}

// uacSide is the state only a dialog of an outgoing call uses.
type uacSide struct {
	call    *OutCall // the call this dialog belongs to
	ackCT   string   // body of the ACK of the first 2xx (delayed offer: our answer, OAN-007)
	ackBody []byte
	ackCSeq uint32
	relSeen bool   // a reliable provisional response was taken
	relLast uint32 // and this was its RSeq (PRK-011)
}

// usageState is the in-dialog requests in flight, either direction.
type usageState struct {
	reinv    *reinvState // our re-INVITE in progress, or nil (UAS-014)
	inRe     *inReinvite // 2xx of an incoming re-INVITE waiting for its ACK (UAS-019)
	inReOpen *Reinvite   // incoming re-INVITE not answered yet (UAS-018)
	inUp     *Update     // incoming UPDATE not answered yet (UPD-004)
	upd      *updState   // our UPDATE in progress (UPD-008)
	refer    *referState // our transfer in progress (RFR-011)
}

type timer interface{ Stop() bool }

// acceptCSeq checks the CSeq of a request from the remote side (DLG-009): a
// number below the stored one is refused, an equal or higher one passes and is stored.
func (d *Dialog) acceptCSeq(n uint32) bool {
	if n < d.remoteCSeq {
		return false
	}
	d.remoteCSeq = n
	return true
}

// nextCSeq returns the CSeq for our next in-dialog request (DLG-008).
func (d *Dialog) nextCSeq() uint32 { d.localCSeq++; return d.localCSeq }

// NewRequest builds an in-dialog request with the route handling of
// §12.2.1.1 (DLG-010, DLG-011, DLG-012) and the next local CSeq (DLG-008). The
// caller hands it to Stack.Send, which adds the top Via.
func (d *Dialog) NewRequest(method syntax.Method) (*syntax.Message, error) {
	return d.build(method, d.nextCSeq())
}

// NewACK builds the ACK for the 2xx of our INVITE (UAC, RFC 3261 §13.2.2.4):
// the INVITE's CSeq number, the dialog's route set and remote target. The
// caller sends it with Stack.SendACK, which gives it a new Via branch.
func (d *Dialog) NewACK() (*syntax.Message, error) {
	return d.build("ACK", d.inviteCSeq)
}

// NewACKFor builds the ACK for the 2xx of the INVITE (or re-INVITE) with CSeq number n.
func (d *Dialog) NewACKFor(n uint32) (*syntax.Message, error) { return d.build("ACK", n) }

func (d *Dialog) build(method syntax.Method, cseq uint32) (*syntax.Message, error) {
	req := &syntax.Message{IsRequest: true, Method: method}
	target := d.RemoteTarget.Clone()
	var routes []string
	if len(d.RouteSet) > 0 {
		first, err := syntax.ParseNameAddr(d.RouteSet[0])
		if err != nil {
			return nil, err
		}
		if first.URI.HasParam("lr") {
			routes = append(routes, d.RouteSet...)
		} else { // strict router: Request-URI is the first Route, the target goes last
			target = first.URI.Clone()
			routes = append(routes, d.RouteSet[1:]...)
			routes = append(routes, "<"+d.RemoteTarget.String()+">")
		}
	}
	req.RequestURI = target
	for _, r := range routes {
		req.Headers.Add("Route", r)
	}
	req.Headers.Add("Max-Forwards", "70")
	req.Headers.Add("From", d.LocalURI)
	req.Headers.Add("To", d.RemoteURI)
	req.Headers.Add("Call-ID", d.ID.CallID)
	req.Headers.Add("CSeq", strconv.FormatUint(uint64(cseq), 10)+" "+string(method))
	if method == "BYE" && d.ByeReason != "" {
		req.Headers.Add("Reason", d.ByeReason) // why we hang up, for the peer's records (RFC 3326)
	}
	return req, nil
}

func sameDialogKey(callID, from, to string) string {
	return callID + "\x00" + to + "\x00" + from
}

// recordRoutes returns the Record-Route values of m in order.
func recordRoutes(m *syntax.Message) []string {
	var out []string
	for _, v := range m.Headers.Values("Record-Route") {
		out = append(out, strings.TrimSpace(v))
	}
	return out
}

// stopSess stops the session timers of the dialog.
func (d *Dialog) stopSess() {
	if d.sess != nil {
		d.sess.stop()
	}
}

// NextHop is where an in-dialog request goes (RFC 3261 §8.1.2, §12.2.1.1): the
// first Route of the route set, or the remote target when there is none, taken
// as written when its host is an IP address. A host name needs the request-side
// resolver of M4 (RFC 3263 §4, RSV-001..); until then, and when the URI cannot be
// read, the address the dialog's first message came from is used.
func (d *Dialog) NextHop() netip.AddrPort {
	var u syntax.URI
	switch {
	case len(d.RouteSet) > 0:
		na, err := syntax.ParseNameAddr(d.RouteSet[0])
		if err != nil {
			return d.Peer.Remote
		}
		u = na.URI
	default:
		u = d.RemoteTarget
	}
	ip, err := netip.ParseAddr(u.Host)
	if err != nil || u.Scheme == "tel" {
		return d.Peer.Remote
	}
	port := u.Port
	if port == 0 {
		port = 5060
		if u.Scheme == "sips" {
			port = 5061
		}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port))
}
