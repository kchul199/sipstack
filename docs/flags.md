# 플래그 참고표 (DOC-004)

이 문서는 실행 파일의 `-h` 출력에서 만든다. 손으로 고치지 않는다. 플래그를 바꾼 뒤 `go test ./test/flagdoc -update`로 다시 만들고, CI가 둘이 같은지 본다.

- 모든 플래그에 기본값이 있다. 기본값 칸이 비어 있으면 빈 문자열(끔)이다.
- 잘못된 값이면 시작할 때 이유 한 줄과 종료 코드 2로 끝난다.
- 비밀값(토큰, 비밀번호)은 플래그보다 환경 변수로 준다. `ps`에 보이지 않는다. 이름은 [runbook.md](runbook.md) 5장.
- systemd에서는 `/etc/sipstack/<이름>.env`의 `ARGS`, 컨테이너에서는 명령 인자로 준다(D-58 ⑤). 예시는 `deploy/examples/`.

## vbgw

SIP 시그널링과 B2BUA. 플래그 56개.

| 플래그 | 형식 | 기본값 | 뜻 |
| --- | --- | --- | --- |
| `-admin` | string |  | address of the /healthz /readyz /metrics server, empty = off (HAA-001; bind to loopback or the LB network) |
| `-admin-client-ca` | string |  | CA bundle (PEM): admin clients must present a certificate it signed |
| `-admin-tls-cert` | string |  | certificate (PEM) of the admin server: with -admin-tls-key it serves HTTPS |
| `-admin-tls-key` | string |  | private key (PEM) of the admin server |
| `-advertise` | string | -listen | host:port for Via and Contact |
| `-agent` | string |  | B2BUA target URI for every incoming call; {user} is replaced by the called user (empty: echo mode) |
| `-bot` |  | false | answer calls without -agent with the media process's bot engine (VBG); otherwise echo |
| `-bot-hangup` | string |  | URI a call is bridged to when its bot ends the session (VBG-007; empty: BYE). Its host is allowed as a transfer target |
| `-bot-lost` | string |  | URI a call is bridged to when its bot engine is lost mid-call (VBG-010; empty: BYE). Its host is allowed as a transfer target |
| `-bot-prefix` | string |  | with -agent: called users starting with this go to the bot (or echo), not to an agent (lab) |
| `-cdr-dir` | string |  | directory for call detail records (JSON lines, rotated by -cdr-max-mb and -cdr-max-age; M5 F5), empty = none |
| `-cdr-hook` | string |  | URL records are POSTed to in batches (JSON lines; token from VBGW_CDR_TOKEN; https is verified) |
| `-cdr-max-age` | duration | 1h0m0s | rotate the CDR file at this age |
| `-cdr-max-mb` | int | 100 | rotate the CDR file at this size |
| `-cdr-raw-numbers` |  | false | write numbers in records unmasked (personal data: needs a reason, CDR-003) |
| `-dns` | string |  | DNS servers for -agent names, comma-separated ip[:port] |
| `-drain` | duration | 2m0s | on SIGTERM (hard time): calls still up then, except those bridged to an agent, hear the farewell and get BYE (HAA-004; 0: stop at once) |
| `-drain-agent` | duration | 5m0s | on SIGTERM: agent calls that could not be handed to the caller's side get the farewell and BYE after this |
| `-drain-soft` | duration | 1m0s | on SIGTERM: the bot is told to finish within this; bot calls still up then hear the farewell and get BYE |
| `-dtls` | string | "accept" | DTLS-SRTP from callers (browsers): accept (answer UDP/TLS/RTP/SAVPF offers when the media process has a DTLS certificate) or off (488 as before); trunk legs never get DTLS (DTL-001) |
| `-fatal-panics` | int | 20 | panics in one minute that make /healthz fail and start the drain, so the node is restarted (operations-faults.md; 0: off) |
| `-from-caller` |  | true | B leg From user is the caller's number (vbgw when unknown, anonymous when withheld) |
| `-ice` |  | false | answer callers that offer ICE (browsers over -ws-listen/-wss-listen) as an ICE-lite agent: credentials, one host candidate, rtcp-mux (M5 F9) |
| `-instance-file` | string | "vbgw.instance" | where the SIP Outbound instance id (urn:uuid) is kept across restarts (RFC 5626, OUT-001) |
| `-listen` | string | "127.0.0.1:5060" | SIP UDP address |
| `-log` | string | "info" | off, info, debug |
| `-max-calls` | int | fits vbgw-media's 1000 legs with agent bridges, PRF-003; sizing.md M6); over it new INVITEs get 503, /readyz says overloaded from 90 % (HAA-002) (default 500 | calls at most |
| `-max-tx` | int |  | live SIP transactions per shard at most; over it 503 (0: the stack default, docs/sizing.md) |
| `-media` | string | "127.0.0.1:7070" | media process mctl addresses, comma separated (host:port or unix:/path); calls go to the least loaded one (MCT-011) |
| `-media-token` | string |  | token for the media process; prefer env VBGW_MEDIA_TOKEN, which ps does not show |
| `-open` |  | false | accept INVITEs from anyone when -trusted-peers is empty on a non-loopback -listen (lab only; security review S3) |
| `-prefer-tls` |  | false | use TLS for sip: targets too when DNS offers it (NAPTR SIPS+D2T, _sips._tcp) |
| `-record` |  | false | record every agent bridge: the media process writes a two-channel WAV (vbgw-media -record-dir, ANC-013) |
| `-register` | string |  | JSON file of registrars to register with (M5 F11): name, registrar, aor, next_hop, transport, user, password_env, expires, outbound; empty = none |
| `-sbc-rules` | string |  | SBC rule file (JSON, M5 F4): trunks, admission, header and number rules, codecs, SRTP per trunk; reloaded on SIGHUP |
| `-shards` | int | 2 | shards |
| `-src-burst` | int | 2*rate | burst of that limit |
| `-src-exempt` | string |  | comma-separated prefixes never rate-limited (the PBX/SBC) |
| `-src-rate` | float |  | max SIP messages per second per source address, 0 = off |
| `-srtp` | string | "off" | SRTP with SDES keys on both legs (RFC 3711, 4568): off, optional (answer RTP/SAVP offers, offer RTP/AVP) or required (RTP/SAVP only; plain offers get 488) |
| `-stats` | duration |  | print counters as a JSON line on stdout this often (0: off) |
| `-tls-advertise` | string | -tls-listen | host:port of the TLS side in Via, Contact and Record-Route |
| `-tls-allow-wildcard` |  | false | let a *.example.com certificate speak for sip.example.com (RFC 5922 says no) |
| `-tls-ca` | string |  | CA certificates (PEM) the peers' certificates must chain to (default: the system's) |
| `-tls-cert` | string |  | our certificate chain (PEM); reloaded on SIGHUP |
| `-tls-cert-warn` | duration | 720h0m0s | warn daily when our certificate expires within this |
| `-tls-client-auth` | string | "none" | client certificates on inbound TLS: none, request or require |
| `-tls-contact` | string | "transport" | our Contact on TLS calls: transport (sip:user@host:port;transport=tls, what most PBXs and SBCs expect) or sips (sips:user@host:port, RFC 5630); a sips: request gets a sips: Contact either way (D-47) |
| `-tls-key` | string |  | the key of -tls-cert (PEM) |
| `-tls-listen` | string |  | SIP over TLS address ip:port (empty: no TLS) |
| `-transfer-to` | string |  | comma-separated hosts a bot may transfer to, besides the caller's side and the -agent host (security review S2) |
| `-trusted-peers` | string |  | comma-separated CIDRs: who may send INVITEs, and the PAI trust domain |
| `-version` |  | false | print the version, commit, build time and Go version, then exit |
| `-ws-listen` | string |  | SIP over WebSocket address ip:port (empty: none) |
| `-ws-origins` | string |  | comma-separated Origin values a browser may connect from (* any); empty: only clients without an Origin |
| `-wss-listen` | string |  | SIP over secure WebSocket address ip:port, with -tls-cert and -tls-key (empty: none) |

## vbgw-media

RTP, SRTP, DTLS, 봇 엔진 연결. 플래그 25개.

| 플래그 | 형식 | 기본값 | 뜻 |
| --- | --- | --- | --- |
| `-admin` | string |  | address of /healthz /readyz /metrics, empty = off (service review V11; bind to loopback or the management network) |
| `-bot` | string |  | bot engine: ws(s)://host:port/path or grpc(s)://host:port; several separated by commas are used in turn, a failed one skipped for 30 s (VBG) |
| `-bot-ca` | string |  | CA certificates (PEM) of wss:// and grpcs:// bot engines (default: the system's) |
| `-bot-cert` | string |  | client certificate (PEM) for wss:// and grpcs:// bot engines; reloaded on SIGHUP |
| `-bot-key` | string |  | key of -bot-cert |
| `-bot-probe` | duration | 5s | check that each bot engine accepts TCP this often; vbgw is not ready when none does (HAA-002, 0: off) |
| `-bot-rate` | int | 8000 | audio rate to and from the bot engine: 8000 or 16000 (bot protocol v0.4, VBG-030) |
| `-bot-token` | string |  | bearer token for the bot engine (or env VBGW_BOT_TOKEN) |
| `-drain` | duration | 6m0s | on SIGTERM: refuse new calls (vbgw uses another media process) and wait this long for calls to end (0: stop at once). Longer than vbgw's -drain-agent plus the farewell, so a node stopped as a whole still plays it (service review V1) |
| `-dtls-max-handshakes` | int | 200 | DTLS handshakes in progress at most; more wait for a slot (DTL-021) |
| `-dtls-timeout` | duration | 10s | longest DTLS handshake of a DTLS-SRTP leg; past it the leg ends (DTL-009) |
| `-farewell` | string |  | farewell prompt played when a drained call ends: WAV, PCM 16-bit mono 8000 Hz, at most 15 s (empty or missing file: a built-in chime) |
| `-listen` | string | "127.0.0.1:7070" | mctl address: host:port, or unix:/path for a Unix socket |
| `-max-calls` | int | 1000 | calls held at most |
| `-media-ip` | string |  | IP address for RTP, given to the signalling process for the SDP (required) |
| `-node` | string | host name | name of this media process |
| `-record-dir` | string |  | directory for recordings of bridged calls (<call ID>.wav, two channels; empty: off, ANC-013) |
| `-record-max` | duration | 4h0m0s | longest recording |
| `-record-min-free` | int | 1073741824 | bytes that must stay free in -record-dir; below it no recording starts (-1: no check) |
| `-rtp-max` | int | 29999 | last RTP port |
| `-rtp-min` | int | 20000 | first RTP port |
| `-stats` | duration |  | print counters as a JSON line on stdout this often (0: off) |
| `-token` | string |  | shared token the signalling process must present (needed when -listen is not loopback); prefer env VBGW_MEDIA_TOKEN, which ps does not show |
| `-tone` | int | 50 | echo mode only: frames of 440 Hz tone before the echo |
| `-version` |  | false | print the version, commit, build time and Go version, then exit |

## sipproxy

SIP proxy와 SBC. 플래그 41개.

| 플래그 | 형식 | 기본값 | 뜻 |
| --- | --- | --- | --- |
| `-admin` | string |  | address of /healthz /readyz /metrics, empty = off |
| `-admin-client-ca` | string |  | CA bundle (PEM): admin clients must present a certificate it signed |
| `-admin-tls-cert` | string |  | certificate (PEM) of the admin server: with -admin-tls-key it serves HTTPS |
| `-admin-tls-key` | string |  | private key (PEM) of the admin server |
| `-advertise` | string | -listen | host:port for Via and Record-Route |
| `-dns` | string |  | DNS servers, comma-separated ip[:port] |
| `-domain` | string |  | comma-separated domains this proxy routes by -route (its own address always counts) |
| `-drain` | duration | 32s | on SIGTERM: refuse new requests with 503 and wait this long for transactions to end |
| `-fatal-panics` | int | 20 | panics in one minute that make /healthz fail (0: off) |
| `-fork-cleanup` |  | false | ACK and BYE the extra dialogs of a forked INVITE (a second 2xx still goes up; for UACs that leave them open, CMP-001) |
| `-hide-key` | string |  | topology key file (one or two lines of 64 hex digits, new then old; mode 0600) the proxy nodes share; reloaded on SIGHUP; empty = a random key per process (D-45) |
| `-hide-topology` |  | false | hide the upstream Vias, Record-Route entries and host-naming headers from the next hop (stateful mode, SBC-016) |
| `-listen` | string | "127.0.0.1:5060" | SIP address (UDP, and TCP with -tcp) |
| `-log` | string | "info" | off, info, debug |
| `-max-contexts` | int | 5000 | requests in progress per shard; over it 503 |
| `-max-tx` | int |  | live transactions per shard at most; over it 503 (0: the stack default) |
| `-mode` | string | "stateful" | stateful (transactions, forking) or stateless (§16.11: one target, nothing kept, PRX-023) |
| `-parallel` |  | false | fork to all targets at once (default: by q, equal q in parallel) |
| `-prefer-tls` |  | false | use TLS for sip: targets too when DNS offers it (NAPTR SIPS+D2T, _sips._tcp) |
| `-record-route` |  | true | stay on the path of dialogs |
| `-recurse` |  | false | follow the Contacts of 3xx responses |
| `-relay` |  | false | let sources outside -trusted-peers send new requests to other domains (an open relay: lab only) |
| `-route` | value |  | user=uri[\|q][,uri[\|q]...] (repeatable; user * is any) |
| `-sbc-rules` | string |  | SBC rules file (JSON: trunks, admission, header and number rules; reloaded on SIGHUP), empty = none (M5 F4) |
| `-serial-timeout` | duration |  | how long one serial group may take (0: Timer C only) |
| `-shards` | int | 2 | shards |
| `-src-burst` | int | 2*rate | burst of that limit |
| `-src-rate` | float |  | max messages per second per source address, 0 = off |
| `-tcp` |  | false | also listen on TCP at the same address |
| `-timer-c` | duration | 3m5s | INVITE branch timer (more than 3 minutes) |
| `-tls-advertise` | string | -tls-listen | host:port of the TLS side in Via, Contact and Record-Route |
| `-tls-allow-wildcard` |  | false | let a *.example.com certificate speak for sip.example.com (RFC 5922 says no) |
| `-tls-ca` | string |  | CA certificates (PEM) the peers' certificates must chain to (default: the system's) |
| `-tls-cert` | string |  | our certificate chain (PEM); reloaded on SIGHUP |
| `-tls-cert-warn` | duration | 720h0m0s | warn daily when our certificate expires within this |
| `-tls-client-auth` | string | "none" | client certificates on inbound TLS: none, request or require |
| `-tls-contact` | string | "transport" | our Contact on TLS calls: transport (sip:user@host:port;transport=tls, what most PBXs and SBCs expect) or sips (sips:user@host:port, RFC 5630); a sips: request gets a sips: Contact either way (D-47) |
| `-tls-key` | string |  | the key of -tls-cert (PEM) |
| `-tls-listen` | string |  | SIP over TLS address ip:port (empty: no TLS) |
| `-trusted-peers` | string |  | comma-separated CIDRs of the trust domain: PAI from others is removed and not sent to others; they may only reach our domains (RFC 3325, security review S1) |
| `-version` |  | false | print the version, commit, build time and Go version, then exit |

## echobot

시험·랩용 에코 UAS. 플래그 43개.

| 플래그 | 형식 | 기본값 | 뜻 |
| --- | --- | --- | --- |
| `-admin` | string |  | address of the /healthz /readyz /metrics server, empty = off (bind to loopback) |
| `-advertise` | string |  | host:port put into Via and Contact (default: -listen, or -media-ip with the listen port when -listen is a wildcard) |
| `-call` | string |  | place one call to this SIP URI after start, resolved with -dns (RFC 3263), e.g. sip:1001@pbx.lab |
| `-call-delay` | duration | 3s | wait before the -call call |
| `-call-from` | string | sip:echobot@<advertise> | From URI of the -call call |
| `-dns` | string |  | DNS servers for -call, comma-separated ip[:port] |
| `-dns-allow-loopback` |  | false | accept loopback addresses from DNS (smoke tests only) |
| `-dtls` | string | "accept" | DTLS-SRTP from browsers: accept (answer UDP/TLS/RTP/SAVPF offers, as an ICE-lite agent) or off (488, DTL-001) |
| `-grace` | duration | 32s | on SIGTERM: how long to let transactions finish before stopping |
| `-jitter` | int | 3 | jitter buffer depth in 20 ms frames, 0 = off |
| `-listen` | string | "127.0.0.1:5090" | UDP address |
| `-log` | string | "info" | log level: off, info, debug (debug also writes masked message dumps) |
| `-media-ip` | string |  | IP address for RTP, put into the SDP (required) |
| `-prefer-tls` |  | false | use TLS for sip: targets too when DNS offers it (NAPTR SIPS+D2T, _sips._tcp) |
| `-queue` | int | 4096 | queue length per shard |
| `-readers` | int | 1 | UDP reader goroutines |
| `-rtcp` | duration | 5s | mean RTCP report interval, 0 = off |
| `-rtp-max` | int | 40999 | last RTP port |
| `-rtp-min` | int | 40000 | first RTP port |
| `-rx-timeout` | duration | 30s | end a call whose peer sends no media for this long (negative: off) |
| `-session-expires` | duration |  | session timer interval offered to callers (RFC 4028), 0 = off; at least 90s |
| `-shards` | int | CPU 수 | shards |
| `-src-burst` | int | 2*rate | burst size of that limit |
| `-src-exempt` | string |  | comma-separated prefixes never limited (trusted PBX/SBC) |
| `-src-rate` | float |  | max messages per second per source address, 0 = off |
| `-stats` | duration | 5s | stats interval, 0 = off |
| `-suppress-silence` |  | false | send no packets when there is nothing to play |
| `-tls-advertise` | string | -tls-listen | host:port of the TLS side in Via, Contact and Record-Route |
| `-tls-allow-wildcard` |  | false | let a *.example.com certificate speak for sip.example.com (RFC 5922 says no) |
| `-tls-ca` | string |  | CA certificates (PEM) the peers' certificates must chain to (default: the system's) |
| `-tls-cert` | string |  | our certificate chain (PEM); reloaded on SIGHUP |
| `-tls-cert-warn` | duration | 720h0m0s | warn daily when our certificate expires within this |
| `-tls-client-auth` | string | "none" | client certificates on inbound TLS: none, request or require |
| `-tls-contact` | string | "transport" | our Contact on TLS calls: transport (sip:user@host:port;transport=tls, what most PBXs and SBCs expect) or sips (sips:user@host:port, RFC 5630); a sips: request gets a sips: Contact either way (D-47) |
| `-tls-key` | string |  | the key of -tls-cert (PEM) |
| `-tls-listen` | string |  | SIP over TLS address ip:port (empty: no TLS) |
| `-tone` | int | 50 | frames (20 ms) of 440 Hz tone before the echo starts, 0 = none |
| `-transfer` | string |  | SIP URI the caller is transferred to with REFER after keying *9 (empty: off) |
| `-trusted-peers` | string |  | IP trunk: comma-separated CIDRs allowed to send INVITEs (empty: anyone; use only on a closed network) |
| `-version` |  | false | print the version, commit, build time and Go version, then exit |
| `-ws-listen` | string |  | SIP over WebSocket address ip:port (empty: none) |
| `-ws-origins` | string |  | comma-separated Origin values a browser may connect from (* any); empty: only clients without an Origin |
| `-wss-listen` | string |  | SIP over secure WebSocket address ip:port, with -tls-cert and -tls-key (empty: none) |
