package mctl

// Command and event names and their arguments (mctl-protocol.md 5장, 6장).
// Both sides use these types, so a field cannot be spelled two ways (design
// review D6).

// Commands (signalling to media).
const (
	OpAlloc          = "alloc"
	OpStart          = "start"
	OpSend           = "send"
	OpUpdate         = "update"
	OpDTMF           = "dtmf"
	OpDigitIn        = "digit_in" // digits that came as SIP INFO, to the leg's bot (CMP-004)
	OpBridge         = "bridge"
	OpUnbridge       = "unbridge"
	OpRelease        = "release"
	OpShutdown       = "shutdown"
	OpRecord         = "record"
	OpFarewell       = "farewell"
	OpTransferResult = "transfer_result"
	OpStats          = "stats"
	OpDrain          = "drain"
	OpSync           = "sync"
)

// Events (media to signalling).
const (
	EvDTMF        = "dtmf"
	EvRxSilence   = "rx_silence"
	EvReleased    = "released"
	EvBotTransfer = "bot_transfer"
	EvBotHangup   = "bot_hangup"
	EvBotLost     = "bot_lost"
	EvKeyWarn     = "srtp_key_warn" // an SDES key of the leg is near its limit: re-key it (SRT-026)
	EvDTLSFailed  = "dtls_failed"   // the leg's DTLS association failed or the peer closed it (DTL-009, DTL-015)
)

// AllocResult is the answer to alloc.
type AllocResult struct {
	Addr string `json:"addr"`
	RTP  int    `json:"rtp"`
	RTCP int    `json:"rtcp"`
	// Fingerprint is the media process's DTLS certificate fingerprint,
	// "sha-256 AB:CD:..." for our a=fingerprint (DTL-011); empty: no DTLS.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// StartArgs are the arguments of start and update.
type StartArgs struct {
	Remote    string   `json:"remote"`
	PT        uint8    `json:"pt"`
	DTMFPT    uint8    `json:"dtmf_pt"`
	Accept    []uint8  `json:"accept,omitempty"`
	Direction string   `json:"direction,omitempty"`
	RxTimeout int      `json:"rx_timeout_s,omitempty"`
	Mode      string   `json:"mode,omitempty"` // "echo" (tests, lab), "bridge_only" or "bot"
	Bot       *BotArgs `json:"bot,omitempty"`
	// SRTP, when set, encrypts the leg (SDES keys, SRT-018); absent on update
	// it turns SRTP off.
	SRTP *SRTPArgs `json:"srtp,omitempty"`
	// ICE, when set, makes the leg an ICE-lite agent (F9); absent: none.
	ICE *ICEArgs `json:"ice,omitempty"`
	// DTLS, when set, keys the leg's SRTP with DTLS-SRTP (DTL-011); SRTP is
	// then absent. The keys stay in the media process.
	DTLS *DTLSArgs `json:"dtls,omitempty"`
}

// DTLSArgs are the DTLS side of a leg (DTL-011): our a=setup role and the
// peer's a=fingerprint values. Fingerprints are public: no key crosses mctl.
type DTLSArgs struct {
	Setup        string   `json:"setup"` // "active" (we are the DTLS client) or "passive"
	Fingerprints []string `json:"fingerprints"`
}

// ICEArgs are a leg's ICE credentials (ours from our SDP, the peer's from
// its) and whether RTCP shares the RTP port. Like keys, never logged.
type ICEArgs struct {
	LocalUfrag  string `json:"local_ufrag"`
	LocalPwd    string `json:"local_pwd"`
	RemoteUfrag string `json:"remote_ufrag"`
	RemotePwd   string `json:"remote_pwd"`
	RTCPMux     bool   `json:"rtcp_mux"`
}

func (a ICEArgs) String() string { return "ice(" + a.LocalUfrag + ")" }

// SRTPArgs are the SDES keys of a leg: Tx is ours (our a=crypto), Rx the
// peer's. They cross mctl only (MCT-013: a local or token-protected link)
// and are never logged: String leaves them out.
type SRTPArgs struct {
	Suite string `json:"suite"`
	Tx    []byte `json:"tx"`
	Rx    []byte `json:"rx"`
}

func (a SRTPArgs) String() string { return "srtp(" + a.Suite + ")" }

// BotArgs are the start fields signalling knows (vbgw-protocol.md 2.1).
type BotArgs struct {
	Direction      string            `json:"direction,omitempty"`
	From           string            `json:"from,omitempty"`
	To             string            `json:"to,omitempty"`
	CallerIDSource string            `json:"caller_id_source,omitempty"`
	Privacy        bool              `json:"privacy,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	DivertedFrom   string            `json:"diverted_from,omitempty"`    // VBG-028
	DiversionWhy   string            `json:"diversion_reason,omitempty"` // VBG-028
}

// OnArgs turn something on or off (send, record, drain).
type OnArgs struct {
	On bool `json:"on"`
}

// EndArgs are the arguments of release.
type EndArgs struct {
	Reason  string `json:"reason,omitempty"`
	SIPCode int    `json:"sip_code,omitempty"`
	Q850    int    `json:"q850,omitempty"` // the peer's Q.850 cause (RFC 3326, RSN-003)
}

// DTMFArgs are the arguments of dtmf.
type DTMFArgs struct {
	Digits string `json:"digits"`
}

// BridgeArgs are the arguments of bridge.
type BridgeArgs struct {
	Peer string `json:"peer"`
}

// ShutdownArgs are the arguments of shutdown.
type ShutdownArgs struct {
	DeadlineMs int64 `json:"deadline_ms"`
}

// TransferResultArgs are the arguments of transfer_result.
type TransferResultArgs struct {
	OK      bool   `json:"ok"`
	SIPCode int    `json:"sip_code"`
	Reason  string `json:"reason,omitempty"`
}

// FarewellResult is the answer to farewell.
type FarewellResult struct {
	DurationMs int `json:"duration_ms"`
}

// SyncArgs are the arguments of sync and its answer.
type SyncArgs struct {
	Calls []string `json:"calls"`
}

// StatsResult is the answer to stats.
// ReleaseResult is the leg's receive quality when it was released (CDR-010).
type ReleaseResult struct {
	Rx       uint64  `json:"rx"`
	Lost     uint64  `json:"lost"`
	JitterMs float64 `json:"jitter_ms"`
	SRTP     bool    `json:"srtp"`
	Record   string  `json:"record,omitempty"` // the recording's file name
}

type StatsResult struct {
	Calls     int    `json:"calls"`
	MaxCalls  int    `json:"max_calls"`
	Draining  bool   `json:"draining"`
	PortsUsed int    `json:"ports_used"`
	Bot       string `json:"bot"`
}
