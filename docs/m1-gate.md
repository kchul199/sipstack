# M1 게이트 검수 결과와 처리 상태

검수: rfc, design, function, security, service 에이전트 5종을 전체 코드에 한 번씩 실행했다(2026-11-12). 판정은 RFC 반려, 설계 조건부 승인, 기능 미통과, 보안 반려, 서비스 조건부 진행 가능이었다. 아래는 지적의 처리 상태다.

## 고친 것

| 지적 | 내용 | 처리 |
|---|---|---|
| RFC F1, 보안 T-01, 설계 R-15 | 요청에 실린 `received`/`rport`로 응답을 제3자에게 보낼 수 있음 | `markVia`가 보낸 쪽 `received`를 버리고 `rport`를 실제 포트로 덮어쓴다. 시험: `TestMarkVia_IgnoresSenderValues` |
| 보안 T-02 | 응답 목적지 검사 없음 | `ResponseDest`가 포트 0, 미지정, 멀티캐스트, zone 주소를 `ErrBadDest`로 거부한다 |
| RFC F5, 설계 R-14 | 400, 503 응답이 Via 규칙을 따르지 않음 | 두 경로 모두 `ResponseDest`를 쓰고 실패하면 출발지로 보낸다 |
| RFC F8, 보안 T-04 | 오류 응답의 To tag가 상수 | `transport.RandomTag()` |
| RFC F15 | `received=[v6]` 대괄호 | `ResponseDest`가 벗긴다 |
| RFC F2 | NIST가 408을 보냄 | `ErrNotAllowed`로 거부 (NIST-13) |
| RFC F10 | `NewClient`가 ACK에 트랜잭션을 만듦 | `ErrACK` |
| RFC F11 | 필수 헤더 없는 ACK에 400 | `Dispose`가 ACK에는 응답하지 않음 |
| RFC F13 | mpart01 생성이 여러 줄 `<hex>`를 못 풀어 NUL 프레이밍 미검증 | 생성기 수정, 본문 553바이트·NUL 2개 단언 |
| 설계 R-01, RFC F12, 보안 X-07 | `Isolate`가 타이머를 멈추지 않고 새 트랜잭션을 지울 수 있음 | `silence()`로 타이머와 콜백을 멈추고 `terminate`는 자기 항목만 지운다 |
| 설계 R-02, 기능 F-01, 보안 S-04 | 타이머 콜백 panic 시 같은 틱의 나머지 타이머 소실, 격리·집계 누락 | 콜백별 recover, 트랜잭션 정지, `Stack.Panics`와 종료 창에 반영 |
| 설계 R-08 | panic 로그에 원인 없음 | panic 값(200자)과 상위 스택 8프레임 기록 |
| 보안 S-01 | 접기 줄 이차 비용 (56KB에 11ms, 30MB 할당) | 한 번에 합침. 시험: `TestFolding_LinearCost` |
| 보안 X-01 | TU가 응답하지 않으면 영구 누수 | `InviteTUTimeout`(5분), `NonInviteTUTimeout`(64×T1) 뒤 `OnTimeout`과 500 |
| 보안 X-06, 서비스 S-07 | 출발지 차단 맵 무제한 | 1만 개 상한과 정리. 차단은 기본 꺼짐, 위험을 운영 문서에 기록 |
| 보안 O-01~O-06 | 마스킹 우회(접기, 압축형 이름, `;` 있는 사용자부, 인증 헤더, 비SDP 본문, 쉼표 목록) | 접기를 풀고, 이름을 정규화하고, 알 수 없는 헤더는 가림(fail closed), 인증 헤더는 스킴만 남김, 비SDP 본문 생략, SDP 개인정보 줄 확대 |
| 보안 O-07, O-08 | 덤프 비용과 파일 안전 | 레벨 확인 뒤 마스킹, `O_EXCL`, 디렉터리 0700 강제, 파일 수 상한, 오류 카운터 |
| 설계 R-12 | `Stack.Send`가 호출자 메시지를 변경 | 복사본에 Via를 붙인다 |
| 기능 F-04, F-07, F-08, F-09, F-17 | 죽은 시험 코드, 응답 코드 경계, Timer H 경계, 기본 한도 | 시험 추가·정정 (`TestResponseClassBoundaries`, `TestIST_TimerHBoundary`, `TestStack_ShardIDBoundaries`, `TestDefaultLimitsAreTheDesignValues`) |
| 기능 F-16, 서비스 S-15 | CI가 누락을 못 잡음 | `reqcheck -strict`, FLT/LIM/LOG 포함, `-skip`으로 알려진 열린 항목만 허용, 퍼징 2종 추가와 실패 입력 보관, `permissions: contents: read` |
| 문서 | README, 요구사항 SYN-027 | 현재 상태로 갱신 |

## 아직 열려 있는 것

### 결정된 것 (2026-11-16, 사용자가 "제안하는 방안으로 진행"을 승인)
| ID | 결정 | 반영 |
|---|---|---|
| D-1 | 트랜잭션 상한 위에 예약분(기본 상한의 10%)을 두어 BYE, CANCEL, To tag 있는 요청은 통과, 새 INVITE는 거절 | `Config.InDialogReserve`, OPS-009 |
| D-2 | 쿠키 없는 branch와 쿠키만 있는 branch를 받아들이고 Call-ID·CSeq를 함께 담은 키로 매칭 | MAT-11 확정, 시험 추가 |
| D-3 | 일치 없는 응답은 카운터를 올리고 OnStray로도 올린다(UAC 코어가 재전송된 200에 ACK를 다시 보내야 한다) | SHD-004 문구 수정, `Stack.Strays()` |
| D-4 | 우아한 종료는 `Drain(ctx)` 뒤 `Stop`. 새 out-of-dialog 요청은 503, 처리 중인 트랜잭션만 기다린다. 유예 시간은 32초(64×T1)를 기본으로 하고 운영자가 `ctx`로 정한다 | OPS-004 |
| D-5 | 파서 1시간, 트랜잭션 30분 | 아래 "퍼징 결과" |
| D-6 | `docs/sizing.md`의 값 | 아래와 그 문서 |
| D-7 | 500 CPS 버스트, 평균 통화 2분 | `docs/test-plan.md` |
| D-8 | CSeq는 2^32-1까지 받는다 | SYN-048, OPS-008 |
| D-9 | `maddr`는 계속 무시한다(반사 위험). 지원이 필요해지면 허용 대역 설정과 함께 새 결정으로 | 변경 없음 |

### M2 구현 (진행 상태)
2026-11-17 추가 완료: `obs`를 `transport`와 `transaction`에 연결(LOG-007~010), `Inbound.At`의 Clock 주입(OPS-010, R-13), D-2와 D-3의 결정 기록(`docs/decisions.md`), `Start` 실패 시 샤드 고루틴 정리(R-11 일부).

이전 완료: 관리 포트와 메트릭(OPS-001, 002), 큐 워터마크 503(OPS-003), Drain(OPS-004), 읽기 루프 recover와 소켓 버퍼(OPS-005, 006), 해시 시드(OPS-007), 예약분(OPS-009). 아래 표에서 남은 것은 나머지다.

(아래 표는 이전 목록 그대로이며, 완료된 항목도 남겨 두었다.)
| 항목 | 출처 |
|---|---|
| `obs`를 Stack과 UDP에 연결(로그 줄, 카운터를 Prometheus 텍스트로 노출, 관리 포트 `/healthz` `/readyz` `/metrics`) | 서비스 S-01, S-02, S-09, 설계 R-09 |
| 큐 high/low 워터마크와 신규 INVITE 503, 응답·ACK·in-dialog 우선, 소스별 속도 제한(503, 400, 재전송 응답), Retry-After 지터 | 설계 R-06, 보안 T-03, T-04, X-03, X-04, X-09, 서비스 S-03, S-19 |
| 샤드 해시에 프로세스별 비밀 시드 | 보안 X-05 |
| UDP 읽기 루프 패킷 단위 recover, 소켓 버퍼 설정, 읽기 오류 백오프, 커널 드롭 관측 | 보안 S-03, 서비스 S-06, 설계 R-22 |
| 바이트 기준 메모리 예산, `MaxMessageSize` 낮추기 검토, 입력 이중 보관 제거 | 보안 S-02, 서비스 S-05 |
| CANCEL을 위한 `Stack.Cancel`(완료: `SendRef`, `Cancel`, `SendACK`, `Post`), 전송 종류 추가를 위한 `Mux`와 `Transport.Send` 비차단 계약(완료: `transport/mux.go`, OPS-013) | 설계 R-03, R-04 |
| 우아한 종료(드레인), `Start` 실패 시 루프 정리, `Stop` 이후 `Send` 오류 | 설계 R-11, 서비스 S-08 |
| 응답 최상위 Via의 sent-by 검증, 100 Trying에 Timestamp 복사, Max-Forwards 처리 위치 | RFC F6, F7 |
| `Inbound.At`을 주입 clock으로 | 설계 R-13 |
| 전이표 행 커버리지 도구, `// rfc:` 태그 | 기능 F-06, F-24, 설계 R-18 |
| SHD-010의 소스별 요청 수 지표 | 기능 F-05 |
| Via 규칙: 응답 Via가 2개 이상이면 버림은 UAC 코어 | RFC (UAC 책임) |

### 외부 조건
IPv6 환경이 없는 곳에서는 TPT-004가 SKIP된다(CI에서는 IPv6 루프백 가용을 확인한다). TMR-008, TMR-013의 목표값은 실시계 부하 측정 뒤 확정한다. FLT-006은 리뷰어 확인이 남았다.

### 2026-11-16 시험 환경 시험에서 나온 항목
| 항목 | 내용 | 처리 |
|---|---|---|
| T-N1 | 2xx 재전송, 2xx에 대한 ACK(새 branch) 매칭이 스택에 없음 | 시험 서버에 구현. M2 UAS 코어/다이얼로그 설계에 반영해야 한다 |
| T-N2 | 같은 요청 10회에 응답 10회 (증폭) | 소스별 속도 제한(M2)으로 처리 |

### 퍼징 결과
| 대상 | 시간 | 결과 |
|---|---|---|
| FuzzParseMessage | 63분 (9분 조각 7회, 워커 1개씩 병렬 실행) | 실패 0, 새 실패 입력 0 |
| FuzzTransactionEvents | 36분 (9분 조각 4회) | 실패 0, 새 실패 입력 0 |

주의: 첫 시도(백그라운드 1시간)는 환경이 17분쯤에 프로세스를 끊어 결과 없이 끝났다. 위 시간은 그 뒤 M2 선행 구현(CSeq 한도, 해시, 큐 워터마크 등)이 들어간 코드에 대해 새로 돌린 것이다. 조각마다 이전 코퍼스를 이어받는다.

## 판정 (자체)
M1 코드는 완료이고 위 "고친 것"을 반영해 `go vet`, `go test -race`, 퍼징을 통과한다. 다음 조건이 남아 M1 게이트 통과 선언은 보류한다: D-2, D-3 결정, 재검수(rfc, security) 1회, FLT-006 확인.
