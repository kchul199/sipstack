# sipstack

From-scratch SIP stack in Go, no third-party dependencies (go.mod has no `require`), and on top of it a voice bot gateway (VBGW) and a SIP proxy.

## Status (2026-12-03: M1–M4 done; M5 in progress — S1 TLS and S2 bot TLS, SRTP done on branch m5-s1s2, see docs/HANDOFF.md)

- Requirements: 633/633 linked to tests or lab evidence (`go run ./test/reqcheck -strict -evidence docs/evidence.md ...`, see `.github/workflows/ci.yml`).
- Tests: 643 test functions, 15 fuzzers (nightly CI), 8 smoke scripts (CI), Docker Asterisk/Kamailio lab (`test/field/lab`, procedure in `docs/field-test-m3.md`).
- Cross-package statement coverage 88.9 % (CI floor 80 %).
- Plans and records: `docs/m4-plan.md`, `docs/m4-sprints.md`, decisions `docs/decisions.md` (D-1 … D-36), architecture `docs/architecture.md`.

## Executables

| Command | What it is |
|---|---|
| `cmd/vbgw` | VBGW signalling process: SIP (UAS, UAC, B2BUA), call policy, transfer (REFER, Replaces, B2BUA bridge), drain and graceful shutdown (D-36). Talks to one or more media processes over `mctl`. Operations: `docs/operations-vbgw.md` |
| `cmd/vbgw-media` | VBGW media process (D-24): RTP ports and sessions, anchoring/relay between legs, recording tap, bot engine connection (WebSocket or gRPC, `docs/vbgw-protocol.md`), farewell prompt |
| `cmd/sipproxy` | Stateful SIP proxy (RFC 3261 §16) with parallel/serial forking, CANCEL, Timer C; optional stateless mode |
| `cmd/echobot` | Reference call bot (echo, tone, DTMF, `*9` transfer) on the in-process media stack |
| `cmd/echouas` | Minimal UAS for load and fault tests |
| `tools/sipsim` | SIP load/test client |

## Packages

| Package | State |
|---|---|
| `syntax` | message, header, URI parser and serializer; error policy (`Dispose`); builders; routing extraction (`ExtractRouting`). RFC 4475 (49) and RFC 5118 (12) vectors pass (`testdata/`, `expect.tsv`). |
| `internal/clock`, `internal/shard` | `Clock`, `Real`, `Fake`; hashed timer wheel (O(1) stop, per-callback panic isolation), shard event loop, branch format `z9hG4bK<shard>.<random>` |
| `transport` | UDP, TCP (framing, per-source connection limit), TLS (M5: handshake limits, client auth, RFC 5922 checks), `Mux`, response path rules (`received`/`rport`), large requests over TCP (§18.1.1), `Fake` transport |
| `internal/certs`, `internal/tlsflag` | certificate store with reload and expiry warning, RFC 5922 name checks, TLS flags shared by the executables (M5) |
| `srtp` | SRTP and SRTCP (RFC 3711), AES_CM_128_HMAC_SHA1_80/32, no allocation per packet (M5) |
| `resolve` | own DNS codec (A, AAAA, SRV, NAPTR, CNAME), RFC 3263 target selection, TTL and negative cache, worker pool off the shards, failed-server back-off |
| `transaction` | ICT, NICT, IST (RFC 6026), NIST (RFC 4320), `Manager`, `Stack` (N shards; `SendURI` with failover to the next server), fault isolation, transaction limit with 503 |
| `obs` | JSON-lines logger, message masking (fail closed), masked/raw dump with audit, `/healthz` `/readyz` `/metrics` (`Admin`) |
| `auth` | Digest client (MD5, SHA-256, SHA-512-256) and server (stateless nonce, nc window, lockout per user and client, uri check) |
| `sdp` | SDP parser and writer, offer/answer negotiator (RFC 3264, 6337), SDES `a=crypto` and SRTP policy (RFC 4568, M5) |
| `ua` | UAS and UAC cores, dialogs and the shared dialog-usage layer (re-INVITE, UPDATE, session timer), 100rel/PRACK, SDP offer/answer, REFER and `Event: refer` NOTIFY (RFC 3515, 3892, 4488), Replaces (RFC 3891), P-Asserted-Identity and Privacy with trust boundary (RFC 3325, 3323), cross-shard lookup (`xshard`) |
| `b2b` | B2BUA: leg pairs on one shard, header policy, CANCEL/BYE propagation, per-leg PRACK and session timer, media process pool (`-media a,b`), orphan sweep, drain and graceful shutdown |
| `mctl` | signalling ↔ media control protocol (length-prefixed JSON, heartbeat, version negotiation), `docs/mctl-protocol.md` |
| `mediasrv` | media process server behind `cmd/vbgw-media` (sessions, bridges, recording, farewell) |
| `media` | RTP, RTCP, G.711, DTMF (RFC 4733), jitter buffer, media session with latching and silence timeout (D-14), comfort noise counted (RFC 3389), relay with SSRC/sequence rewrite, recording tap and two-channel WAV |
| `vbg` | bot session model (audio queue, control messages, shutdown notice), `vbg/ws` WebSocket client (RFC 6455), `vbg/grpc` gRPC client over HTTP/2 (h2c), `vbg/pb` minimal protobuf; spec `docs/vbgw-protocol.md` v0.3 |
| `proxy` | stateful proxy (validation, loop/spiral detection, Record-Route incl. double RR, Max-Breadth, forking, response selection, Timer C, 401/407 merge) and stateless proxy (§16.11) |
| `bot` | PCM frame API for in-process call bots (used by `echobot`) |

Layering is enforced by `test/depcheck` (see `docs/architecture.md` §3): `vbgw` links no media or bot code, `vbgw-media` links no SIP code, `proxy` does not use `ua`.

## Build and test

```
go build ./...
go vet ./...
go test -race ./...
```

Go 1.24 or newer. The smoke tests in `test/smoke` need Python 3; the lab in `test/field/lab` needs Docker.
