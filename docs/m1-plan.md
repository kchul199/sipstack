# M1 진행 기록: 파서, 전송, 트랜잭션 (2026-11-19 정리)

M3 계획(`m3-plan.md`)과 같은 형식으로, 이미 끝난 M1의 범위와 결과를 정리한다. 일자는 기록이 남은 것만 적었다. 구현 영역은 `architecture.md`의 파랑 부분이다.

## 1. 범위

| 묶음 | 접두어 | 요구사항 수 | 내용 |
| --- | --- | --- | --- |
| 메시지와 URI | SYN, URI | 55, 16 | 시작 줄·헤더·본문 파싱과 직렬화, 접기·압축형 이름, 헤더 값 해석, URI, 한도와 오류 처리 |
| 전송(UDP) | TPT | 28 | 수신·송신, 응답 목적지 규칙(`received`/`rport`), 소켓 버퍼, 읽기 오류 처리 |
| 트랜잭션 | ICT, IST, NICT, NIST, MAT, TMR | 13, 15, 9, 13, 14, 13 | RFC 3261 §17 상태기계, 매칭과 branch, 타이머 |
| 샤드와 장애 격리 | SHD, FLT | 10, 6 | Call-ID 기준 샤드 고루틴, panic 격리와 복구 |
| 한도·로그·운영 | LIM, LOG, OPS | 7, 10, 13 | 상한, 개인정보 마스킹, 지표, 관리 포트, 큐 워터마크, 우아한 종료 |

합계 222건. 요구사항 문서 7장의 M1 행은 당시 201건(OPS 제외)으로 적혀 있다.

## 2. 결과

- 구현: `syntax`, `transport`(UDP), `internal/shard`, `internal/clock`, `transaction`, `obs`, 시험 서버 `cmd/echouas`, 시험 도구 `tools/sipsim`.
- 자동 검사: `go vet`, gofmt, `go test -race`, `reqcheck -strict` 연결 완료. 외부 의존 없음(`go.mod`에 `require` 없음).
- 퍼징: `FuzzParseMessage` 63분, `FuzzTransactionEvents` 36분, 실패 0.
- 루프백 시험(`test-plan.md` 7장): 정상 2000 CPS까지 실패·재전송 0, 손실 5%와 지연·재정렬 조건에서도 전부 성공, 동시 약 5000 통화 버스트 정상. 과부하 때 503과 Retry-After가 규칙대로 나갔다.

## 3. 게이트 검수 (2026-11-12)

rfc, design, function, security, service 에이전트 5종으로 전체 코드를 한 번씩 검수했고 지적 사항은 `m1-gate.md`에 처리 상태와 함께 있다. 큰 것만 적으면 다음과 같다.

- 요청의 `received`/`rport`로 응답이 제3자에게 가는 문제, 응답 목적지 검사 부재, 오류 응답의 고정 To tag.
- 타이머 콜백 panic이 같은 틱의 나머지 타이머를 없애는 문제, TU가 응답하지 않을 때의 누수.
- 접기 줄의 이차 비용, 마스킹 우회 경로, 덤프 파일 안전.

결정 D-1~D-9(예약분, 쿠키 없는 branch, 일치 없는 응답 처리, 우아한 종료, 퍼징 시간, 크기 산정, 시험 부하, CSeq 한도, maddr)는 `decisions.md`에 있다.

## 4. 남은 것

- 게이트 통과 선언은 보류 상태다. `m1-gate.md`의 조건 중 D-2, D-3 결정과 FLT-006 확인은 닫혔다(2026-11-16~18). 재검수(rfc, security) 1회는 기록이 없어 **확인이 필요하다**.
- TMR-008, TMR-013 목표값은 실시계 부하 측정 뒤 확정한다.
- TPT-004(IPv6)는 IPv6 환경이 없는 곳에서 SKIP이다.
- 수치는 루프백 결과다. 실망, 동시 500 이상, 소크는 하지 않았다.
