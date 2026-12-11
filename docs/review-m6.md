# M6 에이전트 검수 결과 (G-01)

검수일: 2026-12-11. 기준 커밋은 main `aeea641`이고, 범위는 M5 게이트 merge 뒤의 변경(`ea0b582..aeea641`)이다. 보안, RFC 준수, 기능, 서비스 운영 네 관점은 독립 에이전트가 각자의 작업 트리에서 봤다. 설계 관점은 에이전트를 띄우지 못해 Claude가 메인 세션에서 직접 봤다(M6 코드를 쓴 세션이라 독립성이 낮다). 원래 보고서는 [review-m6/](review-m6/)에 있다.

## 1. 판정

| 관점 | 판정 | P0 | P1 | P2 | 보고서 |
| --- | --- | --- | --- | --- | --- |
| 보안 | 조건부 승인 | 0 | 1 | 3 | [security.md](review-m6/security.md) |
| RFC 준수 | 조건부 통과 | 0 | 3 | 11 | [rfc.md](review-m6/rfc.md) |
| 기능 | 조건부 승인 | 0 | 2 | 2 | [function.md](review-m6/function.md) |
| 서비스 운영 | 조건부 승인 | 0 | 2 | 6 | [ops.md](review-m6/ops.md) |
| 설계(직접) | 조건부 승인 | 0 | 0 | 5 | [design.md](review-m6/design.md) |
| RFC 준수(두 번째) | 불합격 | 1 | 1 | 7 | [rfc-2.md](review-m6/rfc-2.md) |

RFC 관점은 재시작 과정에서 에이전트 두 개가 따로 봤다. 두 번째 검수자는 F2(`passReinvite`)를 임시 b2b 시험으로 재현했다. 상담사 쪽 보류 re-INVITE가 브라우저 레그에 `RTP/AVP` 제안으로 가서 브라우저가 거절하고, 받아 주더라도 `SetDTLS(nil)`로 SRTP가 꺼진다. 이 결과를 받아들여 이 항목을 **P0**으로 올린다. 관점끼리 겹치는 지적을 하나로 합치면 **P0 1건, P1 6건**이다.

## 2. P0, P1 (게이트 전에 고친다)

| 합친 ID | 원래 ID | 파일 | 내용 |
| --- | --- | --- | --- |
| P1-1 | S1, R2 | `dtls/handshake.go` | 핸드셰이크가 끝난 뒤에도 평문(epoch 0) 경보를 받아 연관을 끝낸다. 상대 주소로 위조한 UDP 패킷 하나로 브라우저 호가 끊긴다. 완료 뒤에는 epoch 0 경보를 버린다. 평문 핸드셰이크 레코드는 서버가 클라이언트의 flight 5 재전송을 알아채는 데 쓰므로 처리 방식을 R2 안과 S1 안 중에서 정한다(S1 안은 전부 버리고, 서버 재전송은 epoch 1 Finished로 일어난다고 봤다) |
| P1-2 | R1 | `dtls/handshake.go:114` | 클라이언트가 기대할 message_seq를 처음 받은 조각으로 정한다. HelloVerifyRequest를 보내지 않는 서버(BoringSSL, Chrome)에서 flight 4의 첫 데이터그램을 잃으면 handshake_failure로 끝난다. Start에서 `recvSeq = 0`으로 고정한다 |
| P1-3 | R3 | `dtls/handshake.go:96-108` | 서버가 조각난 ClientHello를 재조립하지 않고 실패한다. ClientHello가 큰 클라이언트(PQ 키 공유 등)와 만나면 문제가 된다 |
| P1-4 | F1 | `b2b/indialog.go:186-191` | 브리지된 브라우저 레그가 re-INVITE를 보내면 mctl `update`에서 DTLS와 ICE가 빠져 평문 RTP가 나간다. `reinviteDone`에서 `dtls`, `ice`도 옮긴다 |
| **P0-1** (옛 P1-5) | F2, R9, 두 번째 R1·R3 | `b2b/indialog.go:124-126`, `sdp/oan.go:149`, `sdp/dtls.go:55-85` | 상담사 쪽 re-INVITE가 브라우저 레그에 `RTP/AVP` offer로 간다. fingerprint, setup, mid, BUNDLE이 빠지고, 받아 주면 DTLS·SRTP가 꺼진다. DTLS로 맺은 레그는 같은 proto, 지문, 역할, mid로 다시 제안한다(RFC 8842 §5.5, RFC 3264 §8). actpass 재제안에서 이전 역할을 유지하는 것도 함께 고친다 |
| P1-6 | V1 | `deploy/systemd/*.service` | 잘못된 플래그(종료 코드 2)에도 systemd가 계속 다시 띄운다. `RestartPreventExitStatus=2` |
| P1-7 | V2 | `deploy/systemd/vbgw.service` | `-instance-file` 기본값이 상대 경로라 `ProtectSystem=strict` 아래에서 Outbound 등록을 켜면 시작하지 못한다. `WorkingDirectory=/var/lib/sipstack` |

## 3. P2 (합친 것)

| 묶음 | ID | 내용 |
| --- | --- | --- |
| DTLS | S2 | 쿠키 확인 전 깨진 패킷 하나로 서버 핸드셰이크가 실패한다(DTL-014) |
| | R4~R8 | MKI가 있는 use_srtp에 빈 MKI로 답하지 않음, 서버 재협상 요청에 연관 종료, SCSV와 renegotiation_info 동시 전송, ServerHello에 상대가 보내지 않은 확장, HelloVerifyRequest의 server_version |
| | 두 번째 R8 | 지문을 확인할 때 가장 강한 해시를 고르지 않고, 아무 해시나 하나 맞으면 통과한다(RFC 8122 §5) |
| | D3 | 핸드셰이크 뒤에도 master secret과 transcript를 들고 있다 |
| | D1 | `SetDTLS`가 Tick 전체를 한 번 더 돈다 |
| SDP | R9 | re-offer의 actpass에 이전 역할을 유지하지 않는다, tls-id 없음(RFC 8842 §5.3) |
| 재키(SRT-026) | F3, R10 | 재키 offer가 상대 방향을 그대로 써 hold 중 방향이 뒤집힌다. offer가 m= 하나라 RFC 3264 §8 위반 |
| | F4, R11 | 491에 다시 시도하지 않는데 경고는 한 번만 오른다. 상대가 같은 키를 돌려줘도 성공으로 본다 |
| SIP | R12 | 305, 380도 Contact로 다시 건다(300~302만 따라야 한다) |
| | R13 | 등록 재시도 지수가 `2^(n-1)`이다. RFC 5626 §4.5는 `2^n`(MUST). HANDOFF의 사용자 결정 대기 항목과 같다 |
| | R14 | History-Info 항목이 둘 이상이면 무조건 전환으로 본다. `handling=required` 무시는 결정 기록이 필요하다 |
| | (기능 4장) | RSN-001: CANCEL의 Reason을 읽지 않는다 |
| 릴리스 | S3, S4, V7 | 태그 이름을 셸에 펼침, 액션·베이스 이미지 고정 없음, 쓰기 토큰 잡에서 시험, 태그가 main에 있는지 보지 않음, lint·스모크 없음, 패치 태그가 `latest`를 덮음 |
| 운영 | V3 | 재키·DTLS 실패 통계가 `/metrics`에 없다 |
| | V4 | DTLS 인증서(30일) 만료 지표와 경고가 없다 |
| | D2 | echobot이 DTLS 실패를 무음 종료로 센다 |
| | D5 | `/metrics`마다 빌드 정보를 다시 읽는다 |
| 문서 | V5, V6, V8, D4 | 빠른 시작의 이미지 태그(`v0.6.0`이 아니라 `0.6.0`), 런북의 종료 순서 문구, 컨테이너 정지 유예, `architecture.md`에 DTLS가 없음 |

## 4. 시험이 합격 기준을 다 증명하지 못한 것 (기능 관점)

DTL-016(새 연관, 전환 중 끊김 없음), DTL-018(b2b 브리지 뒤 re-INVITE), DTL-001(트렁크 B 레그에 DTLS 없음 단언), SRT-026(B 레그, 491, 통화 종료, hold), RSN-001(CANCEL), DTL-022(`-cpu 2` 고정). P1 수정마다 회귀 시험을 붙이며 함께 메운다. `fakeMedia.Update`가 `dtls`, `ice`도 기록하게 한다.

## 5. 문제없다고 확인한 것 (요약)

- 새 암호 코드: PRF, 키 스케줄, EMS, exporter 분할(OpenSSL 3과 양쪽 역할 일치), AES-GCM 논스, 재생 창, 지문 비교, ECDH 점 검사. 퍼저 3종 크래시 0.
- 키는 mctl, 로그, 지표, CDR로 나가지 않는다. 키 전에는 미디어가 막힌다. 핸드셰이크는 경로에 묶인다. 슬롯 회계에 누수가 없다.
- Chrome 제안에 대한 답(proto, fingerprint, setup, rtcp-mux, mid, BUNDLE, 부속 줄 제외).
- S3 기능(3xx 헤더 규칙, Q.850, Diversion, multipart 415, G.722, 봇 16 kHz), 패키징(`-version`, 이미지, 예시 묶음, 플래그 표), 문서의 지표 이름은 모두 코드와 맞다.
- `go test -race ./...`, reqcheck 883/902.

## 6. 다음

1. P0 1건과 P1 6건을 고치고 각각 회귀 시험을 붙인다(변이 확인).
2. 값싼 P2(문서 V5·V6·V8·D4, V3, R12, D2, D5, S3)를 같이 고친다.
3. R13은 사용자 결정 뒤에 고친다.
4. 수정이 끝난 코드로 24시간 소크를 돌린다.

## 7. 수정 현황 (2026-12-11, 브랜치 `m6-review`, 커밋 `af9d18f`)

| ID | 상태 | 수정 | 회귀 시험 | 변이 확인 |
| --- | --- | --- | --- | --- |
| P0-1 | 고침 | `sdp.KeepDTLS`: DTLS 레그에 다시 제안할 때 같은 proto, fingerprint, mid, BUNDLE과 `setup:actpass`, crypto 없음(RFC 8842 §5.5). `Caps.KeepRole`: actpass 재제안에 지금 역할로 답한다(§5.3). `DTLSOf`는 우리가 actpass로 제안했으면 답의 역할에서 우리 역할을 정한다. 지연 제안 re-INVITE(`ua/oan.go`)에도 적용 | `b2b` `TestDTLSBrowserHeldByAgent`, `sdp` `TestKeepDTLS`, `TestKeepRole` | `KeepDTLS` 호출 제거, 역할 유지 제거, actpass 역할 해석 제거: 모두 실패 |
| P1-1 | 고침 | 핸드셰이크가 끝난 뒤 epoch 0 레코드(경보, close_notify, 핸드셰이크)를 버린다. 서버의 마지막 비행 재전송은 epoch 1 Finished 반복으로 일어난다 | `dtls` `TestPlaintextAfterDone` | 버리는 분기 제거: 실패 |
| P1-2 | 고침 | 클라이언트는 Start에서 message_seq 0을 기다린다 | `TestNoHelloVerifyFirstDatagramLost`(HelloVerifyRequest 없는 서버, ServerHello 데이터그램 손실) | 초기화 제거: 실패 |
| P1-3 | 고침 | 서버가 조각난 ClientHello를 하나씩 모은다(`MaxReassembly` 안에서, 다른 조각이 오면 새로 시작) | `TestFragmentedClientHello`(MTU 100, 손실·중복 시드 20개) | 조각 거부로 되돌림: 실패 |
| S2 (P2) | 같이 고침 | 쿠키 확인 전에는 ClientHello가 아니거나 깨진 레코드, 읽을 수 없는 ClientHello를 버린다 | `TestFragmentedClientHello`의 앞부분 | 실패로 되돌림: 실패 |
| P1-4 | 고침 | `reinviteDone`이 `srtp`와 함께 `dtls`, `ice`도 옮긴다. 시험용 `fakeMedia.Update`도 둘을 기록한다 | `b2b` `TestDTLSBrowserReinvite` | `srtp`만 옮기게 되돌림: 실패 |
| P1-6 | 고침 | 세 단위에 `RestartPreventExitStatus=2` | `test/quickstart/dryrun.sh` "a bad flag (exit 2) is not restarted" | main 단위로 실행: `restarts=2`로 실패 |
| P1-7 | 고침 | 세 단위에 `WorkingDirectory=/var/lib/sipstack` | dryrun "relative -instance-file lands in /var/lib/sipstack" | main 단위로 실행: 시작 실패 |

확인: gofmt, `go vet`, `go test -race ./...`, golangci-lint 0건, reqcheck 883/902(변화 없음), `dryrun.sh` 15/15 통과(Debian 12 systemd 컨테이너, `systemd-analyze verify` 포함).

### 7.1 값싼 P2 (같은 브랜치)

| ID | 수정 | 확인 |
| --- | --- | --- |
| V3 | `/metrics`에 `vbgw_srtp_rekeys_total`, `vbgw_srtp_rekey_failed_total`, `vbgw_dtls_failed_calls_total`. 런북 4장 해당 줄에 지표를 더했다 | vbgw를 띄워 `/metrics`에서 세 줄 확인 |
| V5 | 빠른 시작의 이미지 태그 `:0.6.0`(릴리스 워크플로와 같다) | 문서 |
| V6 | 런북 종료 표: 반대로 적으면 vbgw-media가 먼저 내려간다 | 문서(12/10 재현과 같다) |
| V8 | 빠른 시작 `docker run`에 `--restart on-failure:5`, `--stop-timeout 330`(vbgw)·`30`(vbgw-media)과 종료 순서 | 문서 |
| D4 | `architecture.md`: 구조도의 `dtls`, 2장 행, 3장 의존 규칙, 5장 DTLS-SRTP 경계 | 문서 |
| D2 | echobot이 DTLS 실패를 `dtls_ended`로 따로 센다. 통계 줄에 `rx_ended`, `dtls_ended`를 낸다(전에는 `rx_ended`를 세기만 하고 내지 않았다) | 스모크 |
| D5 | `sipstack_build_info`는 한 번만 읽는다(`sync.OnceValue`) | `TestBuildInfoMetric`: 값을 바꿔도 다시 읽지 않음 |
| S3 | `release.yml`: 태그 이름을 `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`로 먼저 거르고, 단계 값은 `env`로 넘겨 셸에 펼치지 않는다 | 정규식에 `v1.1.1$(curl${IFS}x|sh)`, `v1.2.3;id` 거부 확인, YAML 읽기 |
| R12 | 300~302만 Contact로 다시 건다. 305, 380은 호의 실패다. UAC-018 문구도 고쳤다 | `TestRedirectLimits`, 변이(3xx 전체로 되돌림) 실패 |

### 7.2 남은 P2와 R13 (12/11 사용자 지시)

| ID | 수정 | 확인 |
| --- | --- | --- |
| R13 | `ua.Backoff`를 `min × 2^n`으로 바꿨다(첫 대기 30~60초, D-59) | `TestRegisterBackoff`, `TestRegisterRetryAfterShort` |
| R4 | 클라이언트가 MKI를 제안해도 빈 MKI로 답한다(RFC 5764 §4.1.3) | `TestHelloDetails` |
| R5 | 핸드셰이크 뒤 서버에 온 재협상 ClientHello에는 no_renegotiation 경고만 보내고 연관을 유지한다(RFC 5746 §4.4) | 같음 |
| R6 | ClientHello에 SCSV를 빼고 renegotiation_info 확장만 보낸다(RFC 5746 §3.3) | 같음 |
| R7 | ServerHello는 클라이언트가 보낸 확장(RI 또는 SCSV, point_formats, EMS)에만 답한다 | 같음 |
| R8 | HelloVerifyRequest의 server_version을 DTLS 1.0(`fe ff`)으로 보낸다(RFC 6347 §4.2.1) | 같음 |
| 두 번째 R8 | 지문은 우리가 아는 가장 강한 해시의 집합만 비교한다(RFC 8122 §5.1) | `TestFingerprintStrongest` |
| R9 나머지 | 상대 제안에 `a=tls-id`가 있으면 레그마다 고정한 우리 값으로 답하고, 재제안에도 같은 값을 넣는다. 없으면 넣지 않는다(RFC 8842 §5.3, §5.5) | `TestTLSID` |
| D1 | `SetDTLS`는 `dtlsTick`만 부른다 | 미디어 시험 |
| D3 | 핸드셰이크가 끝나면 SRTP 키를 꺼내 두고 master secret, transcript, ECDH 키를 지운다 | `TestExporterSplit` |
| F3, R10 | 재키 offer는 우리 직전 기술에서 키만 바꾼 사본이다(같은 m= 줄, 우리 방향). 보류 중이면 그대로 보류다 | `TestSRTPRekeyHold491SameKey` |
| F4, R11 | 재키의 491과 겹친 offer는 2.1~4초 뒤 최대 3번 다시 한다. ua의 자체 491 재시도는 끄고 b2b가 맡는다. 상대가 같은 키로 답하면 `vbgw_srtp_rekey_failed_total`로 센다 | 같음 |
| RSN-001 | CANCEL의 `Reason: Q.850`을 읽어 CDR `q850`과 봇 `end`에 싣는다(`ua.Call.CancelQ850`) | `TestCDRQ850` |
| R14 ① | History-Info는 뒤 항목에 `cause` URI 파라미터나 `mp` 태그가 있을 때만 전환으로 본다. 등록기의 `rc` 항목은 전환이 아니다 | `TestDiversionOf` |
| R14 ② | multipart의 SDP가 아닌 부분이 `handling=required`를 적었으면 415. 파라미터가 없으면 optional로 본다(D-62 임시 적용). 모든 부분을 본다 | `TestUASMultipartRejected` |
| V4 | `vbgw_media_dtls_cert_expiry_seconds` 지표, 런북 경보 표(3일 미만 경고) | vbgw-media `/metrics`에서 확인(약 30일) |
| S4, V7 | 액션을 커밋 SHA로, 베이스 이미지를 digest로 고정했다. checkout은 `persist-credentials: false`. 릴리스는 CI 전체(`workflow_call`)를 읽기 토큰으로 먼저 돌리고, 쓰기 토큰은 게시 잡에만 준다. 태그 커밋이 main에 있어야 한다. `latest`는 가장 높은 릴리스에만 붙인다 | YAML 읽기, 고정한 베이스로 이미지 빌드 |

변이 확인: R4~R8, 지문, D3, F3, F4, R11, RSN-001, R14 ①② 모두 고친 줄을 되돌리면 해당 시험이 실패했다. D1은 시험으로 가르지 못한다(Tick 전체를 돌아도 결과가 같다).

그 밖에(검수 밖, 스모크로 찾음): vbgw의 미디어 재연결 대기가 1.6초에서 3.2초로 두 배가 되어 설계 상한 2초를 넘었다(`b2b/pool.go`). 미디어가 3초 넘게 내려가 있으면 `vbgw_media_ha.py`가 실패했다. 상한 2초로 고친 뒤 5번 연속 통과.

남은 지적: 없음(P0·P1·P2 모두 처리). D-62는 사용자 확인 대기.
