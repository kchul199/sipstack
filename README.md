# sipstack

From-scratch SIP stack in Go, no third-party dependencies (go.mod has no `require`), and on top of it a voice bot gateway (VBGW) and a SIP proxy.

## Start here

| You want to | Read |
| --- | --- |
| make one call in 30 minutes on a new server | [docs/quickstart.md](docs/quickstart.md) (Korean) |
| run it: start, stop, drain, faults, key rotation, alerts | [docs/runbook.md](docs/runbook.md) |
| look up a flag and its default | [docs/flags.md](docs/flags.md) (generated from `-h`) |
| connect a PBX or SBC | [docs/interop.md](docs/interop.md) |
| size a node | [docs/sizing.md](docs/sizing.md) |
| write a bot engine | [docs/vbgw-protocol.md](docs/vbgw-protocol.md) (v0.4) |

Install: container images (`deploy/docker`, one per process, distroless nonroot) or systemd units (`deploy/systemd`). Example settings for bot, agent bridge, trunk registration, TLS and SRTP, browsers and SBC rules are in `deploy/examples`. Every executable prints its version with `-version`.

## Status (2026-12-14: v0.6.0 released; M6 gate passed, soak SOK-003..007 deferred to a Linux server (D-65))

- Progress and next steps: `docs/HANDOFF.md`. Roadmap after v0.6.0: `docs/enhancement/` (Korean: roadmap `stack-roadmap.md`, M7/v0.7 plan `m7-plan.md`; direction D-66: a call bot gateway framework embedded by in-house Go developers). Team pages for Confluence: `docs/confluence/`. Plan `docs/m6-plan.md`, sprints `docs/m6-sprints.md`, decisions `docs/decisions.md`, requirements `docs/requirements/`.
- Requirements are traced to tests or lab evidence by `go run ./test/reqcheck -strict -evidence docs/evidence.md ...` (the prefix list is in `.github/workflows/ci.yml`).
- CI: race tests, statement coverage floor 80 %, golangci-lint, smoke scripts, image builds; fuzzers nightly. Labs with Asterisk, FreeSWITCH and Kamailio + rtpengine in `test/field/lab` (`docs/field-test-m3.md`).

## What it does, and what it does not

- Does: SIP over UDP, TCP, TLS and WebSocket; B2BUA with bot engine (WebSocket or gRPC, 8 or 16 kHz) or agent bridge; REFER and Replaces transfer; trunk registration with SIP Outbound; SDES-SRTP and DTLS-SRTP; ICE-lite for browsers; G.711 and G.722; SBC rules, CDR, admin API; graceful drain; a stateful and stateless proxy with forking.
- Does not (yet): registrar or location service (REG-006..017), TURN, full ICE, DTLS 1.3, data channels, opus, moving live calls between nodes (D-19).

## Executables

| Command | What it is |
|---|---|
| `cmd/vbgw` | VBGW signalling process: SIP (UAS, UAC, B2BUA), call policy, transfer, trunk registration, CDR, drain. Talks to one or more media processes over `mctl` |
| `cmd/vbgw-media` | VBGW media process (D-24): RTP, SRTP, DTLS-SRTP, relay between legs, recording, bot engine connection, farewell prompt |
| `cmd/sipproxy` | Stateful SIP proxy (RFC 3261 §16) with forking, CANCEL, Timer C, SBC rules and topology hiding; optional stateless mode |
| `cmd/echobot` | Reference call bot (echo, tone, DTMF, `*9` transfer, DTLS-SRTP for browsers) on the in-process media stack |
| `cmd/echouas` | Minimal UAS for load and fault tests |
| `tools/sipsim`, `tools/soak` | SIP load client; soak scrape, verdict and graphs (`docs/soak.md`) |

## Packages

| Package | State |
|---|---|
| `syntax` | message, header, URI parser and serializer; RFC 4475 and RFC 5118 vectors |
| `internal/clock`, `internal/shard` | clocks, hashed timer wheel, shard event loop |
| `transport` | UDP, TCP, TLS (RFC 5922 checks), WebSocket, response path rules |
| `internal/certs`, `internal/tlsflag` | certificate store with reload and expiry warning, shared TLS flags |
| `srtp` | SRTP and SRTCP (RFC 3711), no allocation per packet |
| `dtls` | DTLS 1.2 for DTLS-SRTP (RFC 6347, 5764): ECDHE-ECDSA-AES128-GCM, both roles, use_srtp, exporter; cross-checked with OpenSSL 3 |
| `stun` | STUN messages for ICE-lite and keepalives |
| `resolve` | own DNS codec, RFC 3263 target selection, caches |
| `transaction` | client and server transactions, sharded `Stack`, fault isolation, limits |
| `obs` | JSON-lines logger, masking, dumps, `/healthz` `/readyz` `/metrics` |
| `auth` | Digest client and server |
| `sdp` | SDP parser and writer, offer/answer, SDES `a=crypto`, ICE and DTLS-SRTP answers |
| `ua` | UAS and UAC cores, dialogs, re-INVITE, UPDATE, session timer, PRACK, REFER, Replaces, PAI, registration and Outbound |
| `b2b` | B2BUA: leg pairs, header policy, media process pool, transfer, drain, CDR, SDES re-keying |
| `sbc`, `cdr`, `internal/adminapi` | trunk rules and profiles, call detail records, admin API |
| `mctl`, `mediasrv`, `media` | signalling ↔ media protocol; media process server; RTP, RTCP, codecs, DTMF, jitter buffer, relay, recording |
| `vbg`, `bot` | bot engine clients (WebSocket, gRPC); PCM frame API for in-process bots |
| `proxy` | stateful and stateless proxy |
| `internal/rtmetrics`, `internal/buildinfo` | runtime metrics; version and `sipstack_build_info` |

Layering is enforced by `test/depcheck` (see `docs/architecture.md` §3): `vbgw` links no media or bot code, `vbgw-media` links no SIP code, `proxy` does not use `ua`.

## Build and test

```
go build ./...
go vet ./...
go test -race ./...
deploy/docker/build.sh          # images
```

Go 1.24 or newer. The smoke tests in `test/smoke` need Python 3; the labs and image builds need Docker.
