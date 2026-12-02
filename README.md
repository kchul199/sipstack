# sipstack

From-scratch SIP stack in Go, no third-party dependencies (go.mod has no `require`).

## Status (2026-12-01: M1, M2 and M3 done — M3 gate passed on the Docker Asterisk lab, see docs/m3-gate.md; M4 planned in docs/m4-plan.md)

| Package | State |
|---|---|
| `syntax` | message, header, URI parser and serializer; error policy (`Dispose`); builders; routing extraction (`ExtractRouting`). RFC 4475 (49) and RFC 5118 (12) vectors pass (`testdata/`, `expect.tsv`). |
| `internal/clock` | `Clock`, `Real`, `Fake` |
| `internal/shard` | hashed timer wheel (O(1) stop, per-callback panic isolation), shard event loop, branch format `z9hG4bK<shard>.<random>` |
| `transport` | `Transport` interface, UDP (readers, size limit, parse-error policy, `received`/`rport` always set from the real source), `ResponseDest`, `Fake` transport |
| `transaction` | ICT, NICT, IST (RFC 6026), NIST (RFC 4320), `Manager`, `Stack` (N shards over a transport), fault isolation (`FaultConfig`), transaction limit with 503, TU timeouts |
| `obs` | JSON-lines logger with the four required fields, message masking (fail closed), masked dump and optional raw dump with audit and retention, `/healthz` `/readyz` `/metrics` (`Admin`). Wired into `transport` (`UDPConfig.Log`) and `transaction` (`StackConfig.Log`, `StackConfig.Dump`). |
| `ua` | UAS core: dialogs, 2xx retransmission until ACK (T1 doubling to T2, give up at 64×T1 with BYE), ACK matching from `OnStray`/`OnRequest`, route-set request building, and `Server` (INVITE, CANCEL, BYE, OPTIONS, 481/420/482/405/501). `transport.Mux` joins several transports. See `docs/uas-core.md`. |
| `ua` (M2, M3) | UAC (outgoing calls, CANCEL, ring and CANCEL timeouts, Digest retry, re-INVITE and glare), `Server` access list for IP trunks (`TrustedPeers`), in-dialog requests to the route set or Contact (`Dialog.NextHop`, D-15), SDP offer/answer, 100rel/PRACK, UPDATE, Session Timer (RFC 4028). Counters on `/metrics` (`Server.Collect`, `UAC.Collect`). |
| `auth` | Digest client (MD5, SHA-256, SHA-512-256) and server (stateless nonce, nc window, lockout per user and client, uri check) |
| `sdp` | SDP parser and writer, offer/answer negotiator (RFC 3264, 6337) |
| `media` | RTP, RTCP, G.711, DTMF (RFC 4733), jitter buffer, media session with latching, codec filter and 30 s silence timeout (D-14) |
| `bot`, `cmd/echobot` | PCM frame API for a call bot; `echobot` is the reference bot (echo, tone, DTMF), with `-trusted-peers`, `-advertise`, `-rx-timeout`, BYE on shutdown |
