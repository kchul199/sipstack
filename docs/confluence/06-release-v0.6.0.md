> 원본: 저장소 `docs/releases/v0.6.0.md`. 태그는 6시간 소크 판정과 M6 게이트 뒤에 단다. 그 전까지 이미지와 실행 파일은 받을 수 없다.

# sipstack v0.6.0 (2026-12-11)

## 요약
첫 릴리스다(D-58 ①). VBGW(시그널링 `vbgw`와 미디어 `vbgw-media`)와 SIP proxy·SBC(`sipproxy`)를 이미지와 실행 파일로 낸다. 이 판에서 브라우저(WebRTC, DTLS-SRTP)가 봇과 상담사에 붙고, G.722와 봇 16 kHz, 3xx 다시 걸기, Q.850 원인, 착신 전환 정보, SIP-I multipart 본문을 다룬다.

## 바뀐 동작
| 무엇 | 전 | 지금 | 운영자가 할 일 |
| --- | --- | --- | --- |
| 브라우저 호 | `UDP/TLS/RTP/SAVPF` 제안에 488 | `-dtls accept`(vbgw, echobot)면 DTLS-SRTP로 답한다(M6 S4, D-57) | 브라우저를 받을 노드에 `-ice -dtls accept` |
| DTLS 레그의 re-INVITE | 상대 쪽 re-INVITE가 `RTP/AVP`로 넘어가 SRTP가 꺼졌다 | 같은 지문·mid·BUNDLE, `setup:actpass`로 다시 제안한다(검수 P0-1) | 없음 |
| 등록 재시도 대기 | `30초 × 2^(n-1)`, 첫 대기 15~30초 | `30초 × 2^n`, 첫 대기 30~60초(RFC 5626 §4.5, D-59) | 없음 |
| 3xx | 300~399 모두 Contact로 다시 걸었다 | 300~302만. 305·380은 호의 실패 | 없음 |
| SDES 재키(SRT-026) | 491에 다시 하지 않았다 | 2.1~4초 뒤 최대 3번. 보류 방향 유지 | `vbgw_srtp_rekey_failed_total` 경보 |
| multipart | 모르는 부분은 모두 무시 | `handling=required`인 모르는 부분은 415(D-62 임시 적용) | 없음 |
| systemd 단위 | 종료 코드 2에도 재시작, 상대 경로가 `/`에 놓임 | `RestartPreventExitStatus=2`, `WorkingDirectory=/var/lib/sipstack` | 단위 파일을 새로 설치(`install.sh`) |

## 새 지표
| 실행 파일 | 지표 | 뜻 |
| --- | --- | --- |
| 셋 모두 | `sipstack_build_info{version,commit,go}` | 판 |
| vbgw | `vbgw_srtp_rekeys_total`, `vbgw_srtp_rekey_failed_total`, `vbgw_dtls_failed_calls_total` | 재키, DTLS 실패 호 |
| vbgw-media | `vbgw_media_dtls_handshakes_total{result}`, `vbgw_media_dtls_cert_expiry_seconds` | DTLS 핸드셰이크, 인증서 만료(30일, 3일 미만이면 롤링 재시작) |

새 플래그와 기본값은 `docs/flags.md`(`-h`에서 생성)에 있다. 셋 모두 `-version`을 받는다.

## 올리는 순서
첫 릴리스라 올리는 순서는 `docs/quickstart.md`(새로 띄우기)와 `docs/runbook.md` 2장을 따른다. 띄울 때는 vbgw-media 먼저, 내릴 때는 vbgw 먼저다. mctl은 이 판에서 `DTLSArgs`와 `dtls_failed` 이벤트가 더해졌다. 두 프로세스는 같은 판으로 맞춘다.

## 되돌리는 법
첫 릴리스라 이전 태그가 없다. CDR 파일 형식(JSON 줄)과 SIP Outbound instance 파일(`/var/lib/sipstack/vbgw.instance`)은 다음 판에서도 그대로 읽는다.

## 닫은 요구사항
`go run ./test/reqcheck -strict -evidence docs/evidence.md ...`로 902건 중 열린 것을 뺀 전부. 랩·문서 증빙은 `docs/evidence.md`. M6 에이전트 검수(G-01) 결과와 수정은 `docs/review-m6.md`.

## 알려진 한계
- COD-008: G.722는 ITU-T 시험 벡터로 비트 단위 확인을 하지 못했다(왕복 SNR로만 확인).
- REG-006~017: 등록 서버 역할은 범위 밖이다(D-52). 클라이언트 등록만 한다.
- 소크는 6시간으로 판정했다(D-60). 하루 주기의 일(로그 회전, 인증서 만료 경고)은 소크로 확인하지 않았다.
- DOC-001은 Claude의 시험 실행으로 닫았다(D-61). 팀원 실행 기록은 아직 없다.
- 상용 PBX·SBC 프로파일(D-51)은 장비 이름이 정해지면 더한다.
- 저장소 라이선스가 정해지지 않아 이미지 라벨 `licenses`는 `NOASSERTION`이다.

## 받기
- 이미지: ghcr.io/kchul199/sipstack-{vbgw,vbgw-media,sipproxy}:0.6.0
- 실행 파일: 릴리스의 sipstack-v0.6.0-linux-{amd64,arm64}.tar.gz와 sha256sums.txt
