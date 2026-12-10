# 상호 운용 표 (IOP-005)

작성 2026-12-04(M6 S2). 장비마다 무엇을 실제로 붙여 봤는지 적는다. 기준은 다음과 같다.
- **O**: 랩이나 실장비에서 확인했고 증빙이 있다(`docs/evidence.md` 또는 랩 증빙 폴더).
- **대기**: 랩 절차는 준비했지만 아직 돌리지 않았다.
- **—**: 시험할 수 없거나 해당하지 않는다.

자동 시험(단위·스모크)만 통과한 것은 이 표에 O로 적지 않는다.

## 1. PBX·SBC별 결과

| 기능 | Asterisk 23.5(PJSIP, Docker 랩) | FreeSWITCH(Docker 랩) | Kamailio + rtpengine(SBC 랩) |
| --- | --- | --- | --- |
| 직접 연결 IP 트렁크(UDP) | O. M3 게이트 랩 `evidence/20261201-133846` 외(`m3-gate.md` 8장) | O. IOP-001, 12/09(`evidence/20261209-112606`, `-130601`) | O. 9장, M3 |
| 상담사 B2BUA 브리지 | O. B2B-020, 12/02 | O. 7000, 12/09(`-130601`, 사용자가 들어 확인) | — |
| 봇 연결(WS, gRPC) | O. VBG-027, 12/02 | O. 7100, 12/09(`-112606`) | — |
| REFER, 주의 깊은 전환(Replaces) | O. RFR-022, 12/02 | 시험하지 않음(봇의 브리지 전환만 20장) | — |
| 계정 등록(REGISTER, 인증) | O. OUT-009, 12/09(`-140119`, 망 끊긴 뒤 다시 등록) | O. IOP-002, 12/09(401 뒤 200, 7300, `-130601`) | — |
| Outbound(RFC 5626) | — (Asterisk 23.5가 Outbound를 광고하지 않아 vbgw가 Outbound 없이 등록, 12/09) | — (FreeSWITCH는 기본 설정에서 Outbound를 쓰지 않는다) | — |
| SIP over TLS | O. TLS-026, 12/09(`-133805`, 틀린 SAN은 양쪽 모두 거부) | O. IOP-003, 12/09(7400, 상대 BYE도 TLS, `-124225`) | — |
| TLS Contact 두 형식(D-47) | `;transport=tls` O(12/09, `-133805`). `sips:`는 랩에 전환 설정이 아직 없다 | 두 형식 모두 O. `;transport=tls` 12/09(`-124225`), `sips:` 12/09(`-155344`, BYE가 TLS로 옴) | — |
| SDES-SRTP | O. SRT-025, 12/09(`-133805`) | O. 7400 평문 0, 12/09(`-124225`). 3장 참고 | — |
| 100rel(PRACK) | B 레그 INVITE의 100rel 표시만 O(CMP-008, 12/09). Asterisk가 180을 신뢰성 있게 보내지 않아 PRACK 교환은 없었다 | B 레그 INVITE의 100rel 표시만 O(CMP-009, 12/09). FreeSWITCH가 180을 신뢰성 있게 보내지 않아 PRACK 교환은 없었다 | — |
| 세션 타이머 | O. M3 게이트 랩(장비의 re-INVITE 갱신, `m3-gate.md` 8.4) | B 레그 Session-Expires 표시만 O(CMP-009, 12/09). 갱신은 짧은 호라 보지 않았다 | — |
| DTMF RFC 4733 | O. M3 게이트 랩 | O. 봇 호의 9로 7090 브리지, 12/09(`-112606`) | — |
| DTMF INFO | 대기. 19장(CMP-008) | — | — |
| PAI 읽기 | O. PAI-007, 12/01 | 대기 | — |
| DNS(NAPTR·SRV) 찾기 | O. RSV-022, 12/01 | — | — |
| 토폴로지 은닉(proxy) | O. SBC-028, 12/09(`-150819` 은닉, `-153246` 트렁크 상한 503) | — | — |
| M6 코드로 다시 확인 | O. 12/09 TLS·SRTP, 등록, 은닉 랩(TLS-026, SRT-025, OUT-009, CMP-008, SBC-028) | O. 12/09(IOP-001~003) | O. IOP-004, 12/09(`-153927`, 22항목 PASS) |

## 2. 내장 프로파일과 맞는 장비

| 프로파일 | 맞는 장비 | 근거 |
| --- | --- | --- |
| `generic` | 모르는 장비(기본). B 레그에 100rel과 세션 타이머를 요구하지 않는다 | CMP-002 |
| `asterisk` | Asterisk chan_pjsip | CMP-008, 12/09 랩(`-140119`) |
| `freeswitch` | FreeSWITCH mod_sofia(enable-100rel, enable-timer, caller-id-type pid) | CMP-009 |

상용 장비(Cisco CUBE, Avaya, 통신사 SBC 등)는 아직 정해지지 않았다(D-21, D-51). 이름이 정해지면 그 장비 문서를 보고 프로파일 파일을 만든다. 작성법은 `operations-vbgw.md` 1-3장을 본다. 실물이 있으면 이 표에 열을 더한다.

## 3. 알려진 차이

- Asterisk는 포킹된 두 번째 2xx를 스스로 정리하지 않는다. `sipproxy -fork-cleanup`(CMP-001)으로 대신한다.
- FreeSWITCH는 `rtp_secure_media`를 그 레그에 걸지 않으면(프로파일의 `rtp-secure-media-outbound=optional` 등) `RTP/AVP`에 `a=crypto`를 붙여 제안한다. vbgw는 SDES를 `RTP/SAVP` 제안에서만 받으므로 평문 RTP로 답한다. SRTP가 필요하면 FreeSWITCH 쪽에서 나가는 레그에 `{rtp_secure_media=mandatory:AES_CM_128_HMAC_SHA1_80}`을 건다(12/09 랩).
- 상담사 넘김(Replaces)은 상대 장비가 Replaces를 받아야 한다. 받지 않으면 상담사 상한 뒤 안내를 하고 끝낸다(`m4-gate.md` 4장).
- FreeSWITCH는 기동하는 동안 REGISTER에 `503 Maximum Calls In Progress`와 `Retry-After: 300`으로 답한다. vbgw는 그대로 5분 기다린다(REG-018). FreeSWITCH가 준비된 뒤 vbgw를 띄우면 첫 REGISTER가 바로 200이다(12/10 랩, healthcheck).
- 브라우저(Chrome)는 `UDP/TLS/RTP/SAVPF`로만 제안한다. `vbgw -dtls accept`(기본)와 `-ice`가 있어야 받는다. 12/10 헤드리스 Chrome 159로 echobot까지 ICE·DTLS 완료를 확인했고, 소리와 캡처는 브라우저 랩(DTL-010)에서 본다.

## 4. 장비별 연동 안내 (DOC-002)

아래는 랩에서 통과한 설정이다. 랩 파일은 `test/field/lab/`에 있고, 절차는 `field-test-m3.md`다. vbgw 쪽 예시 env는 `deploy/examples/`에 있다.

### 4.1 Asterisk (chan_pjsip, 23.5에서 확인)

| 항목 | Asterisk 쪽 | vbgw 쪽 |
| --- | --- | --- |
| IP 트렁크 | endpoint + aor(`contact=sip:<vbgw>:5060`) + identify(`match=<vbgw 주소>`) | `-trusted-peers <Asterisk 주소>/32`, SBC 규칙 트렁크 `"profile": "asterisk"` |
| 등록 트렁크 | aor에 고정 contact 없이 `max_contacts=1`, auth | `-register register.json`(`deploy/examples/register`) |
| TLS | TLS transport와 CA(랩: `up.sh`가 `LAB_SECURE=1`일 때 만드는 `protocol=tls` 설정) | `-tls-listen`, `-tls-cert`, `-tls-ca`. 인증서 SAN이 SIP 도메인과 맞아야 한다(틀리면 양쪽 모두 거부) |
| SRTP | endpoint `media_encryption=sdes` | `-srtp optional` 또는 `required`(`deploy/examples/tls-srtp`) |
| DTMF | `dtmf_mode=rfc4733` | 기본 그대로 |
| 랩 설정 | `test/field/lab/asterisk/` | `LAB_M5=1`, `LAB_SECURE=1` |

알려진 차이: 포킹된 두 번째 2xx를 정리하지 않는다(`sipproxy -fork-cleanup`). Outbound를 광고하지 않는다(vbgw는 Outbound 없이 등록한다). 180을 신뢰성 있게 보내지 않아 PRACK 교환은 없다.

### 4.2 FreeSWITCH (mod_sofia, 1.11.3에서 확인)

| 항목 | FreeSWITCH 쪽 | vbgw 쪽 |
| --- | --- | --- |
| IP 트렁크 | gateway 또는 dialplan `bridge sofia/gateway/vbgw/...`, ACL에 vbgw 주소 | 트렁크 `"profile": "freeswitch"`(발신번호는 PAI) |
| 등록 트렁크 | directory 사용자와 비밀번호 | `-register register.json` |
| TLS | TLS 프로필(5091) | `-tls-contact sips`로 `sips:` Contact도 된다(D-47) |
| SRTP | 나가는 레그에 `{rtp_secure_media=mandatory:AES_CM_128_HMAC_SHA1_80}` | `-srtp optional` 이상 |
| 기동 순서 | healthcheck(`fs_cli -x status`에 `is ready`, TLS 프로필 RUNNING) | FreeSWITCH가 준비된 뒤 띄운다 |
| 랩 설정 | `test/field/lab/freeswitch/` | `LAB_FS=1`, `LAB_FS_CONTACT=sips` |

### 4.3 Kamailio + rtpengine (SBC 앞단, 5.6.3과 10.5.3에서 확인)

| 항목 | Kamailio 쪽 | vbgw 쪽 |
| --- | --- | --- |
| 노드 분산 | dispatcher, OPTIONS 감시(`ds_ping_interval 5`, `ds_probing_threshold 2`) | 드레인 중 OPTIONS에 503(runbook.md 2장) |
| 다른 노드로 다시 보내기 | failure_route에서 503이면 `ds_next_dst` | 503 + Retry-After |
| 미디어 | rtpengine `offer`/`answer`, `record-route` | Record-Route를 따라 BYE를 보낸다 |
| 랩 설정 | `test/field/lab/` `Dockerfile.sbc` | `LAB_SBC=1` |

### 4.4 브라우저 (WebRTC)

| 항목 | 브라우저 쪽 | vbgw 쪽 |
| --- | --- | --- |
| 신호 | JsSIP 또는 SIP.js, `wss://` | `-wss-listen`, `-tls-cert`, `-ws-origins <페이지 Origin>` |
| 미디어 | `UDP/TLS/RTP/SAVPF`, BUNDLE, rtcp-mux | `-ice`, `-dtls accept`(기본). 코덱은 PCMU·PCMA(opus 없음) |
| 시험 페이지 | `test/webrtc/index.html` | `deploy/examples/browser` |

### 4.5 새 장비를 붙일 때

1. 장비 설명서에서 다섯 가지를 찾는다: 100rel, DTMF 방식, 발신번호 헤더, 세션 타이머 값, 코덱 순서.
2. SBC 규칙 파일에 프로파일을 만든다(`operations-vbgw.md` 1-3장).
3. 에코 호(빠른 시작), 봇 호, 상담사 브리지, 등록, TLS·SRTP 순으로 걸어 보고 1장 표에 열을 더한다.
