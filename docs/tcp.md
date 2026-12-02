# TCP 전송 (TCP-001 ~ TCP-019)

구현: `transport/tcp.go`, `transport/select.go`, `transport/response.go`(StreamDest), `transaction/manager.go`·`stack.go`(연결 종료 전파, 응답 우회 경로).

## 구조
- 연결마다 읽기 고루틴 1개와 쓰기 고루틴 1개. 소켓 읽기는 읽기 고루틴만, 쓰기는 쓰기 고루틴만 한다(TCP-001, TCP-018). 여러 샤드의 `Send`는 연결의 쓰기 큐(기본 256건)에 넣고 바로 돌아온다. 큐가 차면 `ErrWriteQueueFull`(TCP-010).
- 프레이밍: 선행 CRLF 건너뛰기(TCP-005), CRLFCRLF는 CRLF로 응답(TCP-006), 헤더 블록을 CRLFCRLF까지 읽고 `Content-Length`(또는 `l`)만큼 본문을 읽는다(TCP-002, TCP-003). `Content-Length`가 없거나 깨졌거나 값이 서로 다르면 400을 보내고 닫는다(TCP-004). 크기 상한 초과는 513 후 닫는다. 파싱 오류의 응답·종료는 `syntax.Dispose(…, Stream)`를 따른다.
- 메시지 하나가 시작되면 `MsgTimeout`(30초) 안에 끝나야 한다(느린 송신자 방어). 아무 트래픽이 없는 연결은 `IdleTimeout`(2분)에 닫는다. 쓰기는 `WriteTimeout`(10초). 연결 수는 `MaxConns`(10000).
- 아웃바운드: `dst.Conn`이 있으면 그 연결, 없으면 같은 목적지로 열린 연결, 없으면 새로 연결한다(TCP-007, TCP-008). 연결 시도는 쓰기 고루틴에서 하므로 `Send`는 기다리지 않는다. 동시에 같은 목적지로 보내도 연결은 하나다.
- 역압(TCP-011): Handler가 `TryHandler.TryMessage`를 구현하면 샤드 큐가 가득 찼을 때 읽기 고루틴이 그 메시지를 쥔 채 2ms 간격으로 다시 시도한다. 그동안 그 연결은 더 읽지 않는다. `transaction.Stack`이 구현한다.
- 연결 종료: `OnConnClosed(id, *ConnError{ID, Remote, Err})`. 스택은 그 연결(또는 연결 전에 같은 주소로 보낸) 클라이언트 트랜잭션에 `OnTransportError`를 준다(TCP-009, TCP-019). 서버 트랜잭션은 남겨 두고 응답을 다른 경로로 보낸다.
- 응답 경로(TCP-014, TCP-015, TCP-017): 요청이 온 연결이 열려 있으면 그 연결. 닫혔으면 요청의 맨 위 Via에서 `maddr` → `received` → sent-by 순으로 주소를 고르고 새 연결로 보낸다(`transport.StreamDest`). 포트는 sent-by 포트, 없으면 5060. 그 주소가 실패하거나 Via가 이름뿐이면 `transport.DestResolver`가 이름을 조회하고(포트가 있으면 A/AAAA, 없으면 SRV 뒤 A/AAAA) 얻은 주소를 차례로 시도한다(TCP-016, TCP-020~022).
- TCP-013: Via 전송 종류는 `StackConfig.Proto`에서 오므로 TCP 스택은 `SIP/2.0/TCP`를 쓴다.
- TCP-012: `transport.ChooseProto(size, mtu)`. 경로 MTU를 알면 `size >= mtu-200`, 모르면 `size > 1300`에서 TCP.

## 이번에 하지 않은 것 (정직한 범위)
- **TCP-016** (RFC 3263 §5 응답 목적지): 2026-11-19에 응답 경로만 구현했다(`transport/resolve.go`, 결정 D-12). 요청 경로의 resolver는 M4의 RSV 항목이다(요구사항 6.1).
- **TCP-012 연결**: 선택 함수와 경계값 테스트만 있다. UA가 요청 크기로 전송을 고르는 연결은 resolver·Mux 라우팅과 함께 할 일이다(Via 전송 종류가 요청마다 달라져야 한다).
- 경로 MTU 탐지는 하지 않는다. 호출하는 쪽이 값을 준다.
- 실장비 시험(여러 연결·장시간 유휴, NAT 뒤 연결 재사용)은 아직 없다.
