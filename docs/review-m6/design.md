# M6 검수: 설계 관점 (G-01)

검수일: 2026-12-11. 기준 커밋은 main `aeea641`이고, 범위는 M5 게이트 merge 뒤의 변경(`ea0b582..aeea641`)이다. 에이전트로 띄우는 시도가 다섯 번 막혀서 이 관점은 Claude가 메인 세션에서 직접 봤다. 다른 네 관점은 따로 띄운 에이전트가 보므로 이 보고서와 독립이다. 다만 이 관점의 검수자는 M6 코드를 쓴 세션 자신이라 독립성이 낮다. 게이트 판정 때 이 점을 감안한다.

## 판정

**조건부 승인.** P0 0건, P1 0건, P2 5건.

호를 끊거나 상한을 깨는 결함은 찾지 못했다. P2는 모두 타이밍이 조금 어긋나는 것, 지표 이름, 문서, 메모리를 조금 더 아끼는 정도다.

## 확인한 범위

| 영역 | 본 것 |
| --- | --- |
| `dtls/` | Conn에 소켓도 고루틴도 없는 구조, 재조립 상한(`MaxReassembly`, 메시지 16 KB, 앞선 메시지 8개), transcript가 커지는 범위, 재전송 상태 |
| `media/dtls.go`, `media/session.go`, `media/srtp.go` | 수신 고루틴, Tick, mctl 명령 고루틴 사이의 잠금. `dt`와 `sec` 원자 포인터를 바꾸는 순서. `OnDone`을 부르는 위치와 그때 잡고 있는 잠금. `HandshakeLimit` 슬롯을 모든 경로에서 돌려주는지 |
| `mediasrv/server.go`, `mctl/ops.go` | `applyDTLS`·`dtlsDone`, 이벤트 전송이 막히는지(`mctl.Conn.send`는 큐가 차면 연결을 끊고 막히지 않는다) |
| `b2b` | `events.go`의 `dtlsFailed`, `rekey.go`, `Media.Fingerprint`, `pool.go`의 alloc 순서, `b2b_test.go`의 포트 재시도 |
| 계층 | `test/depcheck`: vbgw는 `dtls`를 링크하지 않고(SDP의 지문 문자열만 다룬다), `dtls`는 모듈 안의 어떤 패키지도 가져오지 않는다 |
| 기타 | `internal/buildinfo`, `internal/rtmetrics`, `test/flagdoc`, `test/pkgcheck`, `docs/architecture.md` |

## 지적

| ID | 심각도 | 파일:줄 | 내용 |
| --- | --- | --- | --- |
| D1 | P2 | `media/dtls.go` `SetDTLS` | DTLS를 시작하려고 `s.Tick(time.Now())` 전체를 부른다. 그래서 `Run`의 20 ms 틱과 별도로 한 번 더 돈다 |
| D2 | P2 | `cmd/echobot/main.go` `applySecure` | DTLS가 실패하면 `onSilent`를 불러 `rxEnded`(무음 종료) 지표로 센다 |
| D3 | P2 | `dtls/conn.go`, `dtls/handshake.go` | 핸드셰이크가 끝난 뒤에도 transcript, master secret, 마지막 비행을 통화 내내 들고 있다 |
| D4 | P2 | `docs/architecture.md` | 새 `dtls` 패키지와 DTLS-SRTP 흐름(SDP → mctl → 미디어 핸드셰이크 → SRTP)이 없다 |
| D5 | P2 | `internal/buildinfo` `Collect` | `/metrics`를 긁을 때마다 `debug.ReadBuildInfo`를 다시 읽는다 |

### D1. `SetDTLS`가 Tick 전체를 한 번 더 돈다

- **동작**: `SetDTLS`는 mctl 명령 고루틴(vbgw-media)이나 샤드 고루틴(echobot)에서 불린다. 그 안에서 `Tick`을 부르면, `Run`의 틱 고루틴과 같은 시각에 `playout`, `fillGap`, `maybeReport`, 오디오 한 프레임 송신이 더 일어난다.
- **영향**:
  - 데이터 경합은 없다. 송신은 `s.mu`, 지터 버퍼는 자체 잠금, `lastFrame`은 원자 변수다.
  - 대신 타이밍이 어긋난다. `start`와 DTLS 인자가 바뀐 `update` 때마다 RTP가 한 프레임 일찍 나갈 수 있다. echobot(지터 버퍼 3)에서는 지터 버퍼에서 한 프레임을 더 꺼낼 수 있다. `fillGap`의 load와 store가 원자적으로 묶여 있지 않아서, 두 Tick이 겹치면 무음 프레임이 한 번 더 들어갈 수 있다.
  - DTLS가 아직 완료되지 않았으면 미디어가 막혀 있으므로 첫 `start` 때는 해가 없다. 문제는 re-INVITE로 새 연관을 맺을 때다(이전 키로 미디어가 흐르는 중).
- **재현**: 시험으로 만들지는 않았다. 코드 경로로 확인했다(`SetDTLS` → `Tick` → `fillGap`·`write`).
- **수정**:

```go
// Before (media/dtls.go, SetDTLS)
	if old := s.dt.Swap(d); old != nil {
		old.release()
	}
	s.Tick(time.Now()) // a client with a known path starts now

// After
	if old := s.dt.Swap(d); old != nil {
		old.release()
	}
	s.dtlsTick(time.Now()) // a client with a known path starts now; the rest of Tick stays on its own clock
```

### D2. echobot이 DTLS 실패를 무음 종료로 센다

`OnDone(err)`에서 `t.onSilent(c)`를 부르므로 `rxEnded`가 늘어난다. 운영자는 이것을 상대 RTP가 끊긴 것으로 읽는다. 호를 끝내는 경로는 맞고, 세는 곳만 틀렸다.

```go
// Before (cmd/echobot/main.go, applySecure)
		if err != nil {
			t.log.Info("dtls ended", "result", dtls.Result(err))
			t.onSilent(c)
		}

// After: 따로 세고, 끝내는 경로는 같다
		if err != nil {
			t.dtlsFailed.Add(1) // echoApp에 atomic.Uint64 추가, stats 줄과 /metrics에 노출
			t.log.Info("dtls ended", "result", dtls.Result(err))
			t.hangup(c) // onSilent에서 rxEnded.Add를 뺀 본체를 떼어 낸 함수
		}
```

### D3. 핸드셰이크 뒤에도 상태를 들고 있다

- **동작**: `Conn`은 완료 뒤에도 `transcript`(약 1.5 KB), `master`(48바이트), 서버 쪽 마지막 비행을 통화가 끝날 때까지 들고 있다.
- **영향**: 레그마다 몇 KB라 크기 문제는 아니다(1000레그면 수 MB). 다만 master secret이 필요 이상 오래 메모리에 남는다. 보안 관점 검수와 겹칠 수 있다.
- **주의**: 서버는 클라이언트가 비행 5를 다시 보내면 마지막 비행을 다시 보내야 한다(RFC 6347 §4.2.4). 그래서 비행은 남기고 나머지만 지운다.
- **수정**:

```go
// Before (dtls/handshake.go, Keys)
	m := prf(c.master, "EXTRACTOR-dtls_srtp", ...)
	...
	return SRTPKeys{...}, true

// After: 키를 한 번 뽑으면 더 쓰지 않는 값을 지운다
	m := prf(c.master, "EXTRACTOR-dtls_srtp", ...)
	...
	clear(c.master)
	c.master, c.transcript = nil, nil
	return SRTPKeys{...}, true
```

이렇게 고치면 `Keys`는 한 번만 부를 수 있다(지금 호출하는 곳은 `media.dtlsKeys` 하나다). 두 번째 호출은 `false`를 돌려주게 하고, 그것을 시험으로 고정한다.

### D4. 구조 문서에 DTLS가 없다

`docs/architecture.md`에는 `dtls`가 한 번도 나오지 않는다. 계층 표와 호 흐름에 다음을 더한다.

- `dtls`: 모듈 안의 의존 없음. `media`와 `mediasrv`, `cmd/vbgw-media`, `cmd/echobot`만 가져온다.
- 흐름: vbgw는 SDP의 지문과 `a=setup`만 다룬다. mctl로는 지문과 역할만 오간다. 인증서, 개인 키, master secret, SRTP 키는 미디어 프로세스 밖으로 나가지 않는다(DTL-008, DTL-011).

### D5. 빌드 정보를 긁을 때마다 다시 읽는다

`buildinfo.Get()`이 `/metrics` 요청마다 `debug.ReadBuildInfo`를 부르고 문자열을 새로 만든다. 값은 프로세스가 도는 동안 바뀌지 않는다.

```go
// Before
func Collect(emit ...) {
	i := Get()
	...
}

// After
var info = sync.OnceValue(Get)

func Collect(emit ...) {
	i := info()
	...
}
```

## 문제없다고 확인한 것

- **슬롯 회계**: `HandshakeLimit`을 돌려주는 경로를 모두 따라갔다. 키 설치(`dtlsKeys`), 실패(`dtlsEnd`), 연관 교체(`SetDTLS`가 이전 것에 `release`), 레그 종료(`closeDTLS`)에서 모두 슬롯을 돌려준다. `slot` 플래그 덕분에 두 번 돌려주지 않는다. 슬롯을 기다린 연관은 한 번만 센다.
- **교체된 연관**: `release`가 `ended`를 세우므로, 교체된 이전 연관이 나중에 시간을 넘겨도 `dtlsEnd`가 `OnDone`을 부르지 않고 현재 키(`sec`)도 지우지 않는다(`s.dt.Load() == d` 검사).
- **잠금 순서**: `OnDone`은 `d.mu`를 놓은 뒤에 부른다. mediasrv의 `dtlsDone`이 부르는 `DTLSTook`이 `d.mu`를 다시 잡아도 교착이 없다. `cb` 카운터로 콜백 안에서 `Close`해도 스스로를 기다리지 않는다(기존 R6 장치).
- **샤드를 막지 않음**: DTLS 이벤트는 `mctl.Conn.send`로 큐에 넣기만 하고, 큐가 차면 연결을 끊는다. 수신 고루틴과 틱 고루틴이 네트워크를 기다리지 않는다. b2b의 `dtlsFailed`와 `rekey`는 샤드에서 돌고, re-INVITE 결과는 콜백으로 같은 샤드에 돌아온다.
- **미디어 막기**: `dtlsWaiting()`(`dt != nil && sec == nil`)이 송수신 네 경로(RTP·RTCP × 보내기·받기)를 모두 막는다. 새 연관이 진행 중이면 이전 키로 계속 흐른다(DTL-016).
- **경로 묶기**: 핸드셰이크는 시작한 경로의 주소에만 답한다. 서버 역할은 SDP 주소나 ICE로 지명된 주소에서 온 첫 ClientHello로만 시작한다.
- **상한**: 재조립 버퍼(레그당 64 KB), 메시지 하나 16 KB, 앞선 메시지 8개, 재생 창 64, 프로세스당 동시 핸드셰이크 `-dtls-max-handshakes`. 상한 밖은 버리고 센다(CLAUDE.md 원칙).
- **계층**: depcheck 허용 목록이 맞다. vbgw는 `dtls`와 `srtp`를 링크하지 않는다.
- **지문 전달**: `MediaPool.alloc`은 `where[mid]`를 채운 뒤 콜백을 부르고, `MctlMedia`는 alloc 응답을 받은 그 자리에서 지문을 저장한다. 그래서 `inbound.go`가 alloc 콜백 안에서 `Fingerprint(midA)`를 읽을 때 값이 이미 있다. 미디어 프로세스가 재시작해 인증서가 바뀌어도 다음 alloc 응답이 새 값을 준다.
- **재키(SRT-026)**: `rekeying` 플래그로 한 번에 하나만 보낸다. `Reinvite`는 실패할 때도 콜백을 부르므로(코드 0) 플래그가 남지 않는다. 호가 먼저 끝나면 `rekeyDone`이 아무것도 하지 않는다.
- **시험 포트 재시도**: `Stack.Start`는 바인딩에 실패하면 샤드 고루틴을 스스로 정리한다. 실패한 시도는 `t.Cleanup`을 등록하지 않으므로 남는 것이 없다.

## 확인하지 못한 것

- **gocyclo 15 목표**: CI lint(상한 30)는 통과했다. 새 함수가 15를 넘는지는 따로 재지 않았다. `dtls.(*Conn).handshakeRecord`와 `clientMessage`가 후보다.
- **D1 재현**: 시험으로 재현하지 않았다. 고친 뒤 회귀 시험을 넣을 때 함께 확인한다.
