# VBGW 운영: 상태 확인, 드레인, 재시작 (HAA-008)

> 2026-12-10(M6 S5): 장애 때 먼저 볼 절차는 [runbook.md](runbook.md)로 모았다. 이 문서는 플래그, 지표, 드레인 단계의 세부 참고로 남긴다.

대상은 `cmd/vbgw`(시그널링)와 `cmd/vbgw-media`(미디어·봇 연결)이다. 결정 D-19(HA 1단계: 노드 여러 대를 앞단이 나눠 받고, 노드가 내려갈 때 진행 중 호는 보존하지 않음), D-24(두 프로세스).

## 1. 상태 확인 (`-admin`)

`vbgw -admin 127.0.0.1:9100`처럼 켠다. 앞단이나 감시 시스템이 닿는 주소로만 연다. `/healthz`, `/readyz`, `/metrics`는 인증이 없고, 관리 경로(1-2장)는 토큰이 있어야 한다.

| 경로 | 200 | 503 |
| --- | --- | --- |
| `/healthz` | 프로세스가 돈다 | 1분에 panic이 `-fatal-panics`(기본 20)회를 넘은 뒤(`OnFatal`, `operations-faults.md`). vbgw는 그때 스스로 드레인하고 종료 코드 3으로 끝난다. 감시자가 다시 띄운다 |
| `/readyz` | 새 호를 받을 수 있다 | 본문이 원인: `draining`(SIGTERM 뒤), `no media process`(연결된 미디어 프로세스 0), `no bot engine`(봇 전용 모드에서 봇 엔진에 닿는 미디어 프로세스 0), `overloaded`(진행 중 호가 `-max-calls`의 90 % 이상), `media full or draining`(연결된 미디어 프로세스가 모두 드레인 중이거나 `-max-calls`에 닿음. 2초마다 폴링) |
| `/metrics` | Prometheus 텍스트 | — |

- 시작 순서(HAA-005): 미디어 프로세스 연결(최대 10초, 하나도 안 되면 종료 코드 1) → SIP 소켓 → `/readyz`. 봇 전용 모드(`-bot`, `-agent` 없음)에서는 미디어 프로세스가 첫 stats 질의(2초 주기)에 `bot: ok`로 답한 뒤에 200이 된다.
- 봇 엔진 확인은 `vbgw-media -bot-probe`(기본 5초)의 TCP 연결 시험과 실제 호의 연결 결과다. 토큰 오류처럼 TCP는 되지만 세션이 거절되는 경우는 호가 실패해야(30초 보류) 드러난다. `vbgw-media -stats`의 `bot_auth_failed`를 감시한다.
- 주요 지표(vbgw):
  - 호와 레그: `vbgw_calls`, `vbgw_legs`, `vbgw_calls_refused_total`, `vbgw_b_failed_total{class}`, `vbgw_ring_timeouts_total`, `vbgw_orphans_total`, `vbgw_replaced_total`, `vbgw_bot_calls_total`
  - 미디어: `vbgw_media_up`, `vbgw_media_busy{node}`, `vbgw_media_lost_calls_total`, `vbgw_media_failovers_total`, `vbgw_media_lost_total`, `vbgw_media_reconnects_total`, `vbgw_media_ended_total`, `vbgw_no_media_total`
  - mctl: `vbgw_mctl_rtt_seconds`(Prometheus 히스토그램: `_bucket`, `_sum`, `_count`), `vbgw_mctl_timeouts_total`
  - 드레인: `vbgw_drain_rejected_total`, `vbgw_drain_bot_notified_total`, `vbgw_drain_handed_off_total`, `vbgw_drain_handoff_failed_total`, `vbgw_drain_farewells_total`
  - 보안: `vbgw_transfers_refused_total`, `vbgw_replaces_refused_total`
  - DNS: `sip_resolve_*`(질의, 캐시 적중, 실패, 만료값 재사용 `sip_resolve_stale_total`)
  - 스택과 UDP 전송 지표
- vbgw-media도 `-admin 127.0.0.1:9101`로 `/healthz`, `/readyz`(드레인 중 503), `/metrics`를 연다. 주요 지표: `vbgw_media_calls`, `vbgw_media_refused_total`, `vbgw_media_lease_expired_total`, `vbgw_media_orphans_total`, `vbgw_media_record_failed_total`, `vbgw_media_record_no_space_total`, `vbgw_media_srtp_calls_total`, `vbgw_media_srtp_auth_failed_total`, `vbgw_media_srtp_replayed_total`, `vbgw_media_srtp_key_warn_total`, `vbgw_bot_connect_failed_total`, `vbgw_bot_tls_failed_total`, `vbgw_bot_auth_failed_total`, `vbgw_bot_lost_total`, `vbgw_bot_frames_dropped_total`
- 로그: 세 실행 파일 모두 stderr에 JSON 한 줄씩 쓴다. 시작·연결·드레인 줄(`module: main`/`media`)은 `-log off`여도 나온다. 미디어 프로세스를 잃거나 다시 붙으면 vbgw가 Warn 줄(`b2b: media process lost`, `… back`, `… stayed away`)을 남긴다. `-stats`는 stdout의 JSON 줄이다.

## 1-2. 관리 API (M5 F6, ADM-001~010)

`VBGW_ADMIN_TOKEN`(sipproxy는 `SIPPROXY_ADMIN_TOKEN`) 환경 변수를 주면 켜진다. 없으면 관리 경로는 없다(404). `-admin-tls-cert`, `-admin-tls-key`로 HTTPS, `-admin-client-ca`를 더하면 클라이언트 인증서까지 요구한다.

| 경로 | 하는 일 |
| --- | --- |
| `GET /calls` | 진행 중인 호(호 ID, 시작, 상태, 트렁크, 레그 수, 봇 여부, 가린 번호). 샤드마다 묻고 1초 안에 못 모으면 `partial: true` |
| `DELETE /calls/{id}` | 두 레그에 BYE(`Reason: SIP;cause=200;text="admin"`), CDR 원인 `admin`. 없는 호는 404 |
| `GET /media` | 미디어 프로세스별 연결, 우리가 잡은 레그 수, 마지막 폴링의 호 수·드레인·RTT |
| `GET /config` | 실행 중인 플래그. 이름에 token, key, pass, secret이 든 값은 `***` |
| `POST /reload` | SBC 규칙(`sbc`)과 인증서(`tls`)를 다시 읽고 항목별 결과를 준다. 하나라도 실패하면 500이고 그 항목은 옛 값을 쓴다 |
| `POST /drain` | SIGTERM과 같은 드레인. **M5부터 토큰이 필요하다**(M4에서는 인증 없이 열렸다) |

- 요청: `curl -H "Authorization: Bearer $VBGW_ADMIN_TOKEN" http://127.0.0.1:9100/calls`
- 제한: 본문 64 KB(413), 출발지마다 초당 10건(429). 속도 제한은 토큰 검사보다 먼저라 틀린 토큰도 초당 10건까지만 401을 받는다. 요청마다 감사 로그 한 줄(`module: admin`, 출발지, 메서드, 경로, 상태). 토큰과 본문은 남기지 않는다.

## 1-3. SBC 규칙, CDR, WebSocket, ICE-lite (M5 F4, F5, F7, F9)

| 플래그 | 프로세스 | 뜻 |
| --- | --- | --- |
| `-sbc-rules file.json` | vbgw, sipproxy | 트렁크(출발지 CIDR 또는 TLS 도메인), 동시 호·CPS 상한, 차단 목록, 헤더 정리, 번호 변환, 코덱·SRTP 정책. SIGHUP이나 `POST /reload`로 다시 읽고, 틀린 파일이면 옛 규칙을 쓴다. 상한을 넘으면 503 + `Retry-After: 5`, 트렁크가 없거나 차단이면 403 |
| `-hide-topology` | sipproxy(stateful만) | 다음 구간에 우리 Via 하나와 우리 Record-Route 하나만 보인다. 안쪽 Record-Route(다중 인터페이스면 안쪽 인터페이스 항목도)는 토큰에 담긴다. 키는 `-hide-key` 파일이고, 없으면 프로세스마다 무작위라 재시작하면 이전 대화의 대화 안 요청은 403이다(D-45) |
| `-cdr-dir dir` | vbgw | 호마다 JSON 한 줄(`cdr.jsonl`). `-cdr-max-mb`(기본 100), `-cdr-max-age`(기본 1h, 둘 다 양수여야 하며 아니면 종료 코드 2)로 `cdr-<끝 시각>.jsonl`로 바꾼다. 번호는 가린다(`-cdr-raw-numbers`로 원문, 개인정보) |
| `-cdr-hook URL` | vbgw | http 또는 https URL만 받는다(아니면 종료 코드 2). 레코드를 100개 또는 1초씩 묶어 POST(JSON lines). 토큰은 `VBGW_CDR_TOKEN`. 실패하면 1초부터 두 배씩 최대 60초 간격으로 다시 보내고, 큐(1만 건)가 넘치면 버리고 센다 |
| `-ws-listen`, `-wss-listen`, `-ws-origins` | vbgw, echobot | 브라우저용 SIP over WebSocket. wss는 `-tls-cert`를 쓴다. Origin 목록이 비면 Origin 없는 클라이언트만 받는다. 우리는 WebSocket을 걸지 않으므로 그 클라이언트에게 가는 요청은 클라이언트가 연 연결로만 간다 |
| `-ice` | vbgw | ICE를 제안한 호(브라우저)에 ICE-lite로 답한다. 소리는 DTLS-SRTP(M6) 전까지 브라우저와는 나지 않는다 |

- 트렁크 프로파일(F10): 규칙 파일의 트렁크에 `"profile": "asterisk"`처럼 준다. 내장은 세 가지다(CMP-010).
  - `generic`: 기본. 프로파일이 생기기 전과 같다.
  - `asterisk`: B 레그에 100rel, Session-Expires 1800·refresher uac, 받은 PAI로 만든 Remote-Party-ID, ulaw 먼저.
  - `freeswitch`(M6): asterisk와 같되 발신번호는 PAI만 쓴다(FreeSWITCH의 caller-id-type pid).

  어느 장비가 어느 프로파일과 맞는지와 시험 결과는 `docs/interop.md`에 있다.

  새 장비는 그 장비의 설명서에서 다섯 가지를 찾아 아래 항목에 옮긴다: 100rel을 쓰는지, DTMF 방식, 발신번호 헤더, 세션 타이머 값, 코덱 순서. 파일의 `"profiles"`에 `base`를 바탕으로 `rel100`(require, supported, off), `dtmf`(rfc4733, info), `caller_id`(pai, pai+rpid, from), `session_expires`, `min_se`, `refresher`, `codec_order`를 바꾼 프로파일을 더한다. `dtmf: info`면 그 트렁크와는 DTMF를 `application/dtmf-relay` INFO로 주고받는다(지표 `vbgw_info_digits_total`, `vbgw_info_digits_sent_total`). 브리지 중에는 미디어 프로세스가 RFC 4733 패킷도 그대로 넘기므로 INFO 트렁크 쪽이 두 방식을 다 받을 수 있다
- sipproxy `-hide-key file`: 은닉 토큰 키(64자리 16진수 한두 줄, 새 키 먼저, 0600). 노드들이 같은 파일을 쓰면 재시작·다른 노드에서도 대화 안 요청이 통한다. 첫 줄 키로 봉인하고 두 줄 모두로 연다. 노드마다 다시 읽는 시점이 다르므로 키는 세 단계로 바꾼다(서비스 검수 V9): ① 모든 노드의 파일을 "옛 키, 새 키"로 바꾸고 다시 읽기(SIGHUP 또는 `POST /reload`). 새 키는 열기만 한다 ② 모든 노드가 ①을 마친 뒤 "새 키, 옛 키"로 바꾸고 다시 읽기 ③ 진행 중 대화가 끝난 뒤(가장 긴 호 시간 이상) 옛 줄을 지우고 다시 읽기. 한 번에 "새 키, 옛 키"로 바꾸면 아직 다시 읽지 않은 노드가 새 키 토큰을 열지 못해 대화 안 요청이 403을 받는다. 없으면 시작 때 무작위 키와 경고 한 줄(D-45). 이 프로세스의 슬롯 지표는 `sbc_pending_invites`다
- 지표: `sbc_*`(트렁크별 거절 이유, 정리한 헤더, 규칙 적중, 다시 읽기 `sbc_reloads_total{result}`), `sip_proxy_topology_bad_total`, `cdr_*`(쌓임, 씀, 버림, 쓰기 실패, 회전, 훅 성공·실패·버림), `sip_ws_*`·`sip_wss_*`(업그레이드, Origin 거절, 프로토콜 오류, 1009), 미디어 `ice_nominated`, `ice_consent_lost`
- CDR 원인 값: `caller_bye`, `callee_bye`, `b_failed`, `no_answer`, `cancelled`, `refused`, `transfer`, `bot_hangup`, `bot_lost`, `media_lost`, `drain`, `admin`, `overload`, `timeout`. 미디어 품질(`media`)과 녹취 파일 이름(`record`)은 미디어 프로세스가 레그를 풀 때 준 값이다. 미디어 프로세스가 답하지 않으면 비어 있다.

## 1-4. 트렁크 등록과 SIP Outbound (M5 F11)

`vbgw -register regs.json`으로 켠다. 파일 형식:

```json
{"registrations": [
  {"name": "pbx", "registrar": "sip:pbx.example.com", "aor": "sip:1000@pbx.example.com",
   "next_hop": "pbx.example.com:5060", "transport": "udp", "user": "1000", "password_env": "PBX_PASSWORD",
   "expires": 3600, "outbound": true}
]}
```

- 비밀번호는 파일에 두지 않는다. `password_env`가 가리키는 환경 변수에서 읽고, 비어 있으면 시작을 거부한다(종료 코드 2). `next_hop`의 이름은 시작할 때 한 번 찾는다.
- 갱신은 허가된 시간의 80 %에서 한다. 실패하면 30초부터 두 배씩 최대 30분까지(흔들림 포함) 기다리고, 503의 Retry-After가 그 대기보다 길면 그만큼 기다린다(최대 하루). 짧은 Retry-After로 대기가 줄지는 않는다.
- 시작한 뒤 등록마다 첫 성공이 올 때까지 `/readyz`는 503 `registration <트렁크>`이다. 그 뒤 갱신이 실패해도 `/readyz`는 바뀌지 않는다. 모든 노드가 같은 PBX에 등록하므로 PBX 재시작 때 모든 노드가 한꺼번에 빠지지 않게 하려는 것이다(서비스 검수 V6). 운영 중 등록 실패는 `vbgw_registered{trunk}` 0과 로그 `registration: failed`(code, retry_in)로 본다. SIGTERM(드레인 뒤)에 바인딩이 있을 수 있는 모든 등록을 Expires 0으로 지운다. 진행 중인 REGISTER가 있으면 그것이 끝난 뒤 지운다(최대 5초).
- `outbound: true`: Contact에 `+sip.instance`(`-instance-file`, 기본 `vbgw.instance`에 저장해 재시작해도 같다)와 `reg-id`, REGISTER에 `Supported: outbound, path`. 레지스트라가 outbound를 받으면 그 흐름으로 가는 B 레그 Contact에 `;ob`를 붙이고, Flow-Timer(없으면 UDP 25초, 연결 120초)의 80~100 % 간격으로 keepalive(UDP는 SIP 소켓에서 STUN Binding, TCP·TLS는 CRLF)를 보낸다. 10초 안에 답이 없으면 흐름이 끊긴 것으로 보고 다시 등록한다.
- 지표: `vbgw_registered{trunk}`, `vbgw_registration_outbound{trunk}`, `vbgw_registration_failures_total{trunk}`, `vbgw_registration_flow_failures_total{trunk}`, `sip_udp_pings_total`, `sip_udp_pings_lost_total`, `sip_tcp_pings_total`, `sip_tcp_pings_lost_total`(TLS 트렁크는 `sip_tls_` 접두사). WebSocket 리스너가 답한 Ping은 `sip_ws_pings_answered_total`, `sip_wss_pings_answered_total`이다.
- 레지스트라 역할(REG-006~017)은 아직 없다. 우리는 등록하는 쪽만 한다.

## 1-1. 시작 검증과 보안 설정 (M4 게이트 검수, D-37, D-38)

| 플래그 | 프로세스 | 기본값 | 필수·권장 |
| --- | --- | --- | --- |
| `-trusted-peers` | vbgw, sipproxy | 없음 | vbgw가 loopback이 아닌 주소에서 들으면 필수. PBX·SBC·앞단 주소 |
| `-media-token` / `-token` | vbgw / vbgw-media | 없음 | vbgw-media가 loopback이 아닌 주소에서 들으면 필수. 환경 변수 `VBGW_MEDIA_TOKEN`을 권장(`ps`에 보이지 않는다) |
| `-bot-token` | vbgw-media | 없음 | 환경 변수 `VBGW_BOT_TOKEN`을 권장 |
| `-dns` | vbgw, sipproxy | 없음 | `-agent`나 경로에 호스트 이름이 있으면 필수 |
| `-media-ip` | vbgw-media | 없음 | 필수. 이 호스트의 유니캐스트 주소 |
| `-record-dir` | vbgw-media | 없음 | 녹취를 쓰면 필수. 권한 0700(아니면 경고) |
| `-record-min-free` | vbgw-media | 1 GiB | 이 아래면 새 녹취를 시작하지 않는다 |
| `-transfer-to` | vbgw | 없음 | 봇 전환 대상 호스트(고객 쪽, `-agent`, `-bot-lost`, `-bot-hangup` 호스트는 자동으로 허용) |
| `-bot-lost`, `-bot-hangup` | vbgw | 없음(BYE) | 봇 엔진을 잃었을 때, 봇이 끊었을 때 고객을 넘길 상담사 URI |
| `-admin` | vbgw, vbgw-media, sipproxy | 없음 | loopback이나 관리망에만 연다. `/healthz`·`/readyz`·`/metrics`는 인증 없음, 관리 경로는 토큰(1-2장). 주소를 열 수 없으면 시작할 때 종료 코드 2 |
| `-drain`, `-drain-soft`, `-drain-agent` | vbgw | 120 s, 60 s, 5 min | 2장 |
| `-drain` | vbgw-media | 6 min | vbgw `-drain-agent`보다 길게 |
| `-tls-listen`, `-tls-cert`, `-tls-key`, `-tls-ca` | vbgw, sipproxy | 없음(TLS 끔) | SIP over TLS(M5 F1). 인증서는 PEM, SIGHUP 으로 재시작 없이 다시 읽는다. 상대 인증서는 RFC 5922 로 확인한다(SAN의 SIP URI, 그다음 DNS 이름, 와일드카드는 `-tls-allow-wildcard` 일 때만) |
| `-tls-contact` | vbgw, echobot | `transport` | TLS 호의 우리 Contact. `transport`는 `sip:vbgw@host:port;transport=tls`(대부분의 PBX·SBC가 기대하는 형식), `sips`는 `sips:vbgw@host:port`(RFC 5630 형식). `sips:` URI로 온 호에는 설정과 관계없이 `sips:` Contact를 쓴다. 포트만 있는 `sip:` URI는 RFC 3263을 따르는 상대가 UDP로 보내므로 쓰지 않는다(RFC 검수 R3, D-47) |
| `-tls-client-auth` | vbgw, sipproxy | `none` | `request` 또는 `require` 면 상대의 클라이언트 인증서를 `-tls-ca` 로 확인한다 |
| `-tls-cert-warn` | vbgw, sipproxy | 30일 | 만료가 이 안이면 하루 한 번 경고. 지표 `sip_tls_cert_expiry_seconds` |
| `-prefer-tls` | vbgw, sipproxy | 끔 | DNS 가 TLS(NAPTR `SIPS+D2T`, `_sips._tcp`)를 주면 `sip:` 대상도 TLS 로 간다 |
| `-srtp` | vbgw | `off` | SDES-SRTP(M5 F3). `optional`: RTP/SAVP 제안은 SRTP로 받고 우리 제안은 RTP/AVP. `required`: 두 레그 모두 RTP/SAVP, 평문 제안은 488, SRTP 없이 답한 B 레그는 끊는다. 레그마다 키를 새로 만든다 |
| `-bot-ca`, `-bot-cert`, `-bot-key` | vbgw-media | 시스템 루트, 없음 | `wss://`, `grpcs://` 봇 엔진(M5 F2). 클라이언트 인증서는 SIGHUP 으로 다시 읽는다. 평문 `ws://`, `grpc://` 가 사설망이 아닌 주소면 시작할 때 경고한다 |


시작할 때 다음이 맞지 않으면 종료 코드 2와 이유 한 줄로 끝난다.

| 프로세스 | 검사 | 바로잡기 |
| --- | --- | --- |
| `vbgw` | `-listen`이 loopback이 아닌데 `-trusted-peers`가 비어 있다 | PBX·SBC·앞단 주소를 `-trusted-peers`에 준다. 랩에서만 `-open` |
| `vbgw` | `-agent` 호스트가 이름인데 `-dns`가 비어 있다 | `-dns`를 주거나 `-agent`에 IP를 쓴다 |
| `vbgw-media` | `-media-ip`가 0.0.0.0, 멀티캐스트, 또는 이 호스트의 주소가 아니다 | 이 호스트의 유니캐스트 주소. SDP에 그대로 실린다 |
| `vbgw-media` | `-listen`이 loopback이 아닌데 `-token`이 없다 | `-token`(vbgw는 `-media-token`) |

봇이 요청하는 전환 대상은 다음 호스트만 허용한다: 고객 쪽(호를 보낸 장비의 Contact 호스트), `-agent`의 호스트, `-bot-lost`의 호스트, `-transfer-to`(쉼표로 구분)에 적은 호스트. 그 밖의 대상이나 URI 헤더(`?…`)가 붙은 대상은 거절하고, 봇에는 결과 403이 간다. `vbgw -stats`와 로그(`b2b: bot transfer refused`)에 남는다.

봇 엔진이 통화 중에 끊기면(`bot_lost`) 기본은 BYE다. `-bot-lost sip:상담@pbx`를 주면 그 대상으로 브리지하고, 그것도 실패하면 BYE로 끝낸다(VBG-010).

상담사(B 레그)의 실패 코드는 대부분 그대로 고객에게 간다. 다만 401/407은 403으로, 503은 500으로 바꾼다. 앞단이 우리 노드를 장애로 보지 않게 하기 위해서다.

과부하와 공격 대비: `-max-tx`(샤드당 트랜잭션 상한, 0이면 기본 50000), `-src-rate`/`-src-burst`(출처별 초당 메시지), `-src-exempt`(제한하지 않을 PBX·SBC). 값은 `sizing.md`를 따른다.

## 1-5. M4에서 M5로 올릴 때 바뀌는 동작

배포 자동화와 감시 설정을 올리기 전에 확인한다(서비스 검수 V19).

| 바뀐 것 | M4 | M5 | 할 일 |
| --- | --- | --- | --- |
| `vbgw -max-calls` 기본값 | 2000 | 500 (M6 S1, PRF-003) | 미디어 프로세스의 레그 상한(기본 1000)과 맞춘 값이다. 더 받으려면 `sizing.md` M6 실측으로 코어를 잡고 두 값을 함께 올린다 |
| `POST /drain` | 인증 없음 | 토큰 필요. `VBGW_ADMIN_TOKEN`이 없으면 경로 자체가 없어 **404** | 롤링 업그레이드 스크립트에 토큰을 넣는다. 404를 성공으로 보지 않는다. SIGTERM으로도 같은 드레인이 된다 |
| SIGHUP | 다시 읽을 것이 없으면 프로세스 종료(Go 기본 동작) | 언제나 "다시 읽기". 다시 읽을 것이 없으면 아무 일도 없다 | logrotate 등이 SIGHUP을 보내도 된다 |
| `/readyz` | 등록 없음 | 등록이 있으면 각 등록의 첫 성공까지 503 `registration <트렁크>` | 시작 대기 시간에 등록 시간을 더한다 |
| TLS Contact | `sip:vbgw@host:5061` | `sip:vbgw@host:5061;transport=tls`(`-tls-contact sips`면 `sips:vbgw@host:5061`) | 따로 할 일 없음. 상대 BYE가 이제 TLS로 온다 |
| WebSocket 지표 | 없음 | 보낸 keepalive `sip_ws_pings_total`, 받은 Ping에 답한 수 `sip_ws_pings_answered_total` | 대시보드 이름 확인 |

## 1-6. G.722와 봇 16 kHz (M6 S3, D-54 임시 적용)

기본은 바뀌지 않는다. 8 kHz G.711만 쓰고, 봇에는 8 kHz를 준다. 아래 두 설정을 켤 때만 달라진다.

| 설정 | 하는 일 | 주의 |
| --- | --- | --- |
| SBC 규칙 트렁크의 `"codecs": ["PCMU", "PCMA", "G722"]` | 그 트렁크에 G.722(PT 9, `G722/8000`)를 제안하고, 상대 제안에 있으면 받는다. 순서는 트렁크 프로파일의 `codec_order`를 따른다(`asterisk`, `freeswitch`는 PCMU, PCMA, G722) | 목록에 `G722`가 없으면 프로파일에 있어도 쓰지 않는다(COD-009). G.722 레그와 G.711 레그를 브리지하면 미디어 프로세스가 변환한다(COD-011). 그만큼 CPU가 든다(`sizing.md`에 G.722 실측은 아직 없다) |
| `vbgw-media -bot-rate 16000` | 봇에 16 kHz(20 ms에 640바이트)를 주고 받는다. `start.audio.rate`가 16000이 된다(규격 v0.4) | 봇 엔진이 v0.4를 알아야 한다. 모르는 봇은 640바이트 프레임을 8 kHz로 잘못 읽는다. G.711 레그는 2배로 늘려 준다(광대역이 생기지는 않는다). 8000과 16000 밖의 값은 종료 코드 2 |

종료 안내(`-farewell`)는 8 kHz WAV 그대로 둔다. 16 kHz 봇이면 미디어 프로세스가 늘려서 튼다.

## 2. 드레인과 종료 (HAA-003, HAA-004, D-36)

`SIGTERM`을 보내거나 관리 포트에 `POST /drain`(`curl -X POST http://127.0.0.1:9100/drain`, 202)을 보내면 새 호를 막고, 남은 호를 상태에 따라 가장 부드러운 방법으로 내보낸다. 호가 0이 되는 순간 종료한다.

1. 즉시: `/readyz` 503 `draining`. 새 대화 밖 요청(INVITE, OPTIONS)은 503 + Retry-After. 앞단이 OPTIONS로 감시하면 이것으로 노드를 뺀다(HAA-006).
2. 즉시, 진행 중 호를 상태별로:

| 호 상태 | 처리 | 고객이 느끼는 것 |
| --- | --- | --- |
| 응답 전(봇 연결 중, 상담사 벨) | 503 + Retry-After, 상담사 레그는 CANCEL. 앞단(dispatcher failure_route)이 다른 노드로 다시 보낸다 | 연결음이 조금 길어진다 |
| 봇과 대화 중 | 봇에 `shutdown{deadline_ms = soft}`(봇 규격 0.3). 봇이 마무리 인사 뒤 끊거나 상담사로 넘긴다 | 자연스러운 종료 |
| 상담사와 브리지 중 | 고객 쪽에 REFER + Replaces(상담사 레그): 장비가 고객과 상담사를 직접 잇고 vbgw는 빠진다. 그 뒤 녹취·통계는 장비 쪽에만 남는다 | 아무것도 모른다 |
| 그 밖(상담 호 진행 중, 에코) | 기다린다 | — |

3. **soft**(`-drain-soft`, 기본 60초): 아직 남은 봇 호(상담사 레그 없는 호)에 종료 안내를 들려준 뒤 BYE.
4. **hard**(`-drain`, 기본 120초): 상담사와 브리지된 호를 뺀 남은 호 모두 안내 후 BYE.
5. **상담사 상한**(`-drain-agent`, 기본 5분): 넘기기에 실패한 상담사 호도 안내(양쪽이 듣는다) 후 BYE.
6. 안내가 끝나면(최대 15초) 아직 남은 것은 BYE로 끊고 종료한다.

우리가 끊는 BYE에는 `Reason: SIP;cause=503;text="gateway shutdown"`이 붙는다(장비의 통화 기록용, RFC 3326). 로그: `draining: …`, `drain: rejected … bot told … agent calls handing off …`, `drain soft time: farewell to N calls`, `drain over: … after Ns`. 지표: `b2b` 통계의 DrainRejected, BotNotified, HandedOff, HandoffFailed, Farewells.

기다리는 중 신호를 한 번 더 보내면 바로 5단계(모든 호 안내 후 BYE)로 간다. `SIGINT`(Ctrl-C)는 드레인 없이 끝낸다. `-drain 0`이면 SIGTERM도 그렇다. 이때도 살아 있는 호에는 BYE(Reason)를 보내고(최대 2초) CDR을 `cause=drain`으로 남긴다. 로그는 `stopping without drain: calls ended with BYE: N`이다.

종료 안내: `vbgw-media -farewell 파일.wav`(PCM 16비트, 모노, 8000 Hz, 15초 이하). 없거나 파일이 없으면 내장 차임(1초)을 쓴다. Mac에서 한국어 음성으로 만드는 법: `tools/make-farewell.sh`(기본 문구 "고객님, 시스템 점검으로 통화가 곧 종료됩니다. 잠시 후 다시 걸어 주시기 바랍니다. 감사합니다."). `vbgw-media`도 SIGTERM이면 새 호를 거절하고 호가 끝나기를 기다린다(`-drain`).

**두 프로세스를 함께 내릴 때의 순서(M4 게이트 검수 V1):** vbgw에 먼저 SIGTERM을 보내고, vbgw가 끝난 뒤 vbgw-media를 내린다. 종료 안내는 미디어 프로세스가 재생하므로, 미디어가 먼저 끝나면 안내 없이 끊긴다. 같이 신호를 받는 배치(파드 하나, `docker compose stop`)에서도 안내가 나가도록 `vbgw-media -drain` 기본값은 6분이다. 이 값은 vbgw의 `-drain-agent`(5분)에 안내 15초와 여유를 더한 것이다. `-drain-agent`를 늘리면 이 값도 같이 늘린다.

오케스트레이터 설정: 종료 유예(`terminationGracePeriodSeconds`, `docker stop -t`)를 `-drain-agent` + 30초 이상으로 둔다(기본값이면 5분 30초). 짧으면 안내와 BYE 전에 SIGKILL을 받는다. 상담사 호 넘기기(REFER + Replaces)는 장비·SBC가 Replaces를 받아야 한다. 받지 않으면 상담사 호는 상한까지 이어지다 안내 후 끝난다.

## 3. 재시작 절차

한 노드를 바꿀 때(버전 올림, 설정 변경):

1. 대상 노드에 SIGTERM. 앞단이 그 노드를 빼는 것을 확인한다(Kamailio: `kamcmd dispatcher.list`에서 상태가 `IP`/`DX`가 아님).
2. `vbgw_calls`가 0이 되거나 2장의 단계가 끝나 프로세스가 끝나기를 기다린다(봇 호는 보통 1분 안, 상담사 호는 넘기기에 성공하면 바로).
3. 새 프로세스를 띄운다. 같은 주소·포트로 바로 다시 연다(UDP는 대기 상태가 없고, 관리 포트는 Go가 SO_REUSEADDR를 켠다).
4. `/readyz` 200과 앞단 복귀를 확인한 뒤 다음 노드로 간다. 노드는 한 번에 하나씩 바꾼다. 남은 노드가 전체 부하를 받을 수 있어야 한다(`sizing.md`).

미디어 프로세스를 바꿀 때: vbgw에 미디어 주소를 여러 개 주었다면(`-media a,b`) 바꿀 vbgw-media에 SIGTERM을 보낸다. 그 프로세스는 새 호를 거절하고(vbgw는 다른 미디어로 보낸다) 진행 중 호가 끝나기를 `-drain`(기본 6분)까지 기다린 뒤 끝난다. 그 vbgw-media의 `/readyz`가 503 `draining`인 것으로 확인한다. 그냥 내리면 그 프로세스의 호는 2초 안에 다시 붙지 않을 때 양쪽 BYE로 끝난다(MCT-015). 2초 안에 다시 붙으면(같은 프로세스의 짧은 끊김) 호는 이어진다.

## 4. 앞단 구성 예 (HAA-007 랩 구성)

Kamailio dispatcher, OPTIONS 감시:

```
modparam("dispatcher", "ds_ping_method", "OPTIONS")
modparam("dispatcher", "ds_ping_interval", 5)
modparam("dispatcher", "ds_probing_mode", 1)
modparam("dispatcher", "ds_probing_threshold", 2)
modparam("dispatcher", "ds_ping_reply_codes", "class=2")
# dispatcher.list
1 sip:10.0.0.21:5060 0 0
1 sip:10.0.0.22:5060 0 0
```

드레인 중인 노드는 OPTIONS에 503으로 답하므로 감시 두 번(약 10초) 뒤 빠진다. 그 사이 새 INVITE는 503 + Retry-After를 받고, dispatcher가 `ds_next_dst`로 다른 노드에 다시 보내게 하면 잃는 호가 없다.

DNS SRV로 나눌 때: 노드마다 같은 우선순위, 가중치로 비율을 정한다. DNS는 노드를 빨리 빼지 못하므로(TTL), 드레인 중 503 + Retry-After를 받은 상대가 다음 SRV 대상으로 넘어가는지(RFC 3263 4.3) 장비별로 확인한다.

HTTP 감시(쿠버네티스 등): `readinessProbe`는 `/readyz`, `livenessProbe`는 `/healthz`. `overloaded`로 빠진 노드는 호가 줄면 스스로 돌아온다.

## 5. 잃는 것

- vbgw 프로세스가 죽으면(SIGKILL, OOM, 장비 장애): 그 노드의 진행 중 호. BYE를 못 보내므로 상대(트렁크, 상담사)는 RTP 무음 감시나 세션 타이머로 정리한다. 미디어 프로세스는 mctl이 끊긴 뒤 임대 시간(32초) 안에 포트를 반납한다.
- 상대가 BYE 없이 사라지면: 미디어 프로세스가 30초 무음 뒤 `rx_silence`를 올리고 vbgw가 호를 끝낸다(M4 게이트 검수 D1에서 고침).
- 미디어 프로세스가 명령을 읽지 않으면: 쌓인 명령이 4096개를 넘을 때 vbgw가 그 연결을 끊고, 그 미디어의 호를 연결을 잃었을 때처럼 정리한다. SIP 처리는 막히지 않는다(검수 D3).
- 드레인 시간이 지나면: 남은 호(안내 후 BYE). 상담사 호는 넘기기에 성공하면 잃지 않는다.
- 미디어 프로세스가 죽으면: 그 프로세스의 호(BYE로 끝남). 다른 미디어 프로세스의 호는 그대로.
- 봇 엔진이 죽으면: 그 엔진에 붙은 봇 호는 끝난다(`bot_lost`). 새 봇 호는 다른 엔진 주소로 간다(`-bot a,b`, 실패한 주소 30초 보류). 모든 주소가 안 되면 새 봇 호는 거절되고 봇 전용 노드는 `/readyz` 503.
- 호 상태를 다른 노드로 옮기는 기능은 없다(D-19, HA 2단계 범위).

## 검수

이 문서는 리뷰어가 확인하고, 랩 확장(S5-06: Kamailio dispatcher 뒤 vbgw 두 쌍)에서 4장의 구성을 그대로 시험한다.
