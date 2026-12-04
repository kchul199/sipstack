# 상호 운용 표 (IOP-005)

작성 2026-12-04(M6 S2). 장비마다 무엇을 실제로 붙여 봤는지 적는다. 기준은 다음과 같다.
- **O**: 랩이나 실장비에서 확인했고 증빙이 있다(`docs/evidence.md` 또는 랩 증빙 폴더).
- **대기**: 랩 절차는 준비했지만 아직 돌리지 않았다.
- **—**: 시험할 수 없거나 해당하지 않는다.

자동 시험(단위·스모크)만 통과한 것은 이 표에 O로 적지 않는다.

## 1. PBX·SBC별 결과

| 기능 | Asterisk 23.5(PJSIP, Docker 랩) | FreeSWITCH(Docker 랩) | Kamailio + rtpengine(SBC 랩) |
| --- | --- | --- | --- |
| 직접 연결 IP 트렁크(UDP) | O. M3 게이트 랩 `evidence/20261201-133846` 외(`m3-gate.md` 8장) | 대기. 20장 7000·7100(IOP-001) | O. 9장, M3 |
| 상담사 B2BUA 브리지 | O. B2B-020, 12/02 | 대기. 20장 7000 | — |
| 봇 연결(WS, gRPC) | O. VBG-027, 12/02 | 대기. 20장 7100 | — |
| REFER, 주의 깊은 전환(Replaces) | O. RFR-022, 12/02 | 시험하지 않음(봇의 브리지 전환만 20장) | — |
| 계정 등록(REGISTER, 인증) | 대기. 19장(OUT-009) | 대기. 20장 7300(IOP-002) | — |
| Outbound(RFC 5626) | 대기. 19장 | — (FreeSWITCH는 기본 설정에서 Outbound를 쓰지 않는다) | — |
| SIP over TLS | 대기. 18장(TLS-026) | 대기. 20장 7400(IOP-003) | — |
| TLS Contact 두 형식(D-47) | 대기. 18장 | 대기. 20장(`LAB_FS_CONTACT=sips`) | — |
| SDES-SRTP | 대기. 18장(SRT-025) | 대기. 20장 7400 | — |
| 100rel(PRACK) | 대기. 19장(asterisk 프로파일) | 대기. 20장(freeswitch 프로파일) | — |
| 세션 타이머 | O. M3 게이트 랩(장비의 re-INVITE 갱신, `m3-gate.md` 8.4) | 대기. 20장 | — |
| DTMF RFC 4733 | O. M3 게이트 랩 | 대기. 20장(봇 호의 9) | — |
| DTMF INFO | 대기. 19장(CMP-008) | — | — |
| PAI 읽기 | O. PAI-007, 12/01 | 대기 | — |
| DNS(NAPTR·SRV) 찾기 | O. RSV-022, 12/01 | — | — |
| 토폴로지 은닉(proxy) | 대기. 19장(SBC-028) | — | — |
| M6 코드로 다시 확인 | M5 게이트 랩 대기(G-00) | — | 대기. 20-4장(IOP-004) |

## 2. 내장 프로파일과 맞는 장비

| 프로파일 | 맞는 장비 | 근거 |
| --- | --- | --- |
| `generic` | 모르는 장비(기본). B 레그에 100rel과 세션 타이머를 요구하지 않는다 | CMP-002 |
| `asterisk` | Asterisk chan_pjsip | CMP-008 랩 대기 |
| `freeswitch` | FreeSWITCH mod_sofia(enable-100rel, enable-timer, caller-id-type pid) | CMP-009 |

상용 장비(Cisco CUBE, Avaya, 통신사 SBC 등)는 아직 정해지지 않았다(D-21, D-51). 이름이 정해지면 그 장비 문서를 보고 프로파일 파일을 만든다. 작성법은 `operations-vbgw.md` 1-3장을 본다. 실물이 있으면 이 표에 열을 더한다.

## 3. 알려진 차이

- Asterisk는 포킹된 두 번째 2xx를 스스로 정리하지 않는다. `sipproxy -fork-cleanup`(CMP-001)으로 대신한다.
- 상담사 넘김(Replaces)은 상대 장비가 Replaces를 받아야 한다. 받지 않으면 상담사 상한 뒤 안내를 하고 끝낸다(`m4-gate.md` 4장).
