# 치명 오류와 복구 절차 (FLT-006)

> 2026-12-10(M6 S5): 운영자 절차는 [runbook.md](runbook.md) 3장에 있다. 이 문서는 스택이 스스로 하는 일의 세부 참고다.

## 스택이 스스로 처리하는 것
| 상황 | 동작 | 관측 |
|---|---|---|
| 이벤트 처리 중 panic | 해당 이벤트의 트랜잭션을 격리(타이머를 멈추고 콜백 없이 폐기)하고 샤드 루프는 계속 돈다 | `Stack.Panics`, `Loop.Panics` |
| 타이머 콜백 panic | 같은 틱의 다른 타이머는 계속 실행되고, 그 트랜잭션은 콜백 없이 종료된다 | `Stack.Panics` |
| TU가 응답하지 않음 | `InviteTUTimeout`(5분), `NonInviteTUTimeout`(64×T1) 뒤 TU에 `OnTimeout`을 알리고 500으로 응답한다 | 로그 |
| 같은 출발지 주소에서 연속 panic (`FaultConfig.BlockAfter`) | `BlockFor` 동안 그 주소의 메시지를 버린다 | `Stack.Blocked` |
| 시간 창 안의 panic 횟수 (`ShutdownAfter`/`ShutdownWindow`) | `OnFatal`을 한 번 호출한다. 프로세스를 내리고 재시작할지는 호출자(서비스 main)가 정한다 | 로그 한 줄: 메시지 해시와 출발지(본문 없음) |
| 트랜잭션 상한 초과 (`Config.MaxTransactions`) | 새 요청에 503 + Retry-After | `Stack.Limited()` |

## recover로 잡히지 않는 오류
다음은 Go 런타임이 프로세스를 종료시키므로 코드로 복구할 수 없다.
- `fatal error: all goroutines are asleep`, 동시 map 접근(`concurrent map writes`), 스택 초과, 메모리 부족(OOM kill).

### 절차
1. 컨테이너 재시작 정책을 `restart: always`(또는 오케스트레이터의 동등 설정)로 둔다. 프로세스가 죽으면 자동으로 다시 뜬다.
2. 재시작하면 진행 중이던 트랜잭션과 호는 사라진다. 상대는 타이머(Timer B/F/H)로 정리한다. 호 보존은 이 단계의 범위가 아니다.
3. 재시작 직후 로그의 마지막 `event panic:` 줄(메시지 해시, 출발지, panic 값, 상위 스택 8프레임)과 런타임 오류 출력을 모은다. 메시지 본문은 로그에 없으므로, 원문이 필요하면 해시가 일치하는 패킷을 캡처에서 찾는다.
4. 같은 출발지에서 반복되면 앞단 방화벽에서 차단한다. 스택의 출발지 차단(`BlockAfter`)은 기본이 꺼져 있다. UDP는 출발지 위조가 쉬워 정상 피어(트렁크 SBC)를 차단시키는 수단이 될 수 있으므로, 켤 때는 신뢰 피어가 아닌 환경에서만 쓴다. 추적 항목은 주소 1만 개로 제한된다.
5. 재현되는 입력은 `testdata/fuzz` 회귀 파일로 보존하고 원인을 고친다.
6. `OnFatal` 연결: 서비스 main은 `OnFatal`에서 graceful shutdown을 시작하고 0이 아닌 코드로 종료해 재시작을 유도한다.

## 검수
이 문서는 리뷰어(function/design)가 확인한다.
