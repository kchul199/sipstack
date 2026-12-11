# 전체 구조와 마일스톤별 구현 영역

처음 작성 2026-11-19, M4 반영 2026-12-02(G-02), M5 반영 2026-12-04(게이트 검수 D6). 모듈 `sipstack`(Go, 외부 의존 없음). 아래 그림의 색은 그 부분이 어느 마일스톤에서 구현됐는지를 뜻한다. 의존 방향은 위에서 아래로만 허용되고 `test/depcheck`가 CI에서 검사한다.

## 1. 구조도

### 1.1 패키지

```mermaid
flowchart TB
  subgraph APP["실행 파일"]
    vbgw["cmd/vbgw 시그널링 프로세스"]:::m4
    vbgwm["cmd/vbgw-media 미디어 프로세스"]:::m4
    sipproxy["cmd/sipproxy proxy"]:::m4
    echobot["cmd/echobot 시험 콜봇"]:::m3
    echouas["cmd/echouas 시험 UAS"]:::m2
    sipsim["tools/sipsim 시험 도구"]:::m1
  end
  subgraph CALL["호 제어"]
    b2b["b2b: B2BUA, 레그, 미디어 풀, 드레인"]:::m4
    proxy["proxy: stateful·stateless, 포킹"]:::m4
    sbc["sbc: 트렁크 정책, 번호·헤더 규칙, 프로파일, 토폴로지 은닉 키"]:::m5
    cdr["cdr: 호 기록 파일·훅"]:::m5
  end
  subgraph UA["ua: UAC, UAS, 다이얼로그"]
    core["UAS·UAC 코어, 2xx 재전송, ACK, 인증 재시도"]:::m2
    usage["대화 중 요청 공통 계층 (re-INVITE, UPDATE, 세션 타이머)"]:::m4
    m3ua["100rel/PRACK, UPDATE, Session Timer, Offer/Answer"]:::m3
    refer["REFER·NOTIFY, Replaces, PAI·Privacy, 샤드 간 조회"]:::m4
    reg["REGISTER 클라이언트, RFC 5626 Outbound, INFO DTMF"]:::m5
  end
  subgraph MEDIAP["미디어 면"]
    mediasrv["mediasrv: 세션·브리지·녹취·안내"]:::m4
    vbg["vbg: 봇 세션, ws, grpc, pb"]:::m4
    media["media: RTP, RTCP, G.711, DTMF, 지터, 세션"]:::m3
    relay["media: 중계(앵커링), 녹취 탭, WAV"]:::m4
    srtp["srtp: SRTP·SRTCP (RFC 3711), media의 ICE-lite"]:::m5
    dtls["dtls: DTLS 1.2 핸드셰이크, DTLS-SRTP 키 (RFC 6347, RFC 5764)"]:::m6
    bot["bot: 같은 프로세스용 PCM API"]:::m3
  end
  mctl["mctl: 시그널링 ↔ 미디어 제어"]:::m4
  subgraph MID["프로토콜 보조"]
    auth["auth: Digest"]:::m2
    sdp["sdp: 파서, 작성, Offer/Answer"]:::m3
    resolve["resolve: DNS 코덱, RFC 3263, 캐시"]:::m4
    stun["stun: STUN 메시지 (ICE 점검, keepalive)"]:::m5
    registrar["registrar, NAT 서버 기능"]:::gap
  end
  subgraph TXN["transaction (RFC 3261 §17)"]
    txn["ICT, IST, NICT, NIST, 과부하 제어, SendURI·다음 서버"]:::m1
    shard["internal/shard: 샤드 루프, 타이머 휠"]:::m1
  end
  subgraph TP["transport"]
    udp["UDP, 응답 경로 규칙"]:::m1
    tcp["TCP, Mux, 큰 요청 TCP 전환"]:::m2
    tls["TLS, WebSocket(SIP), internal/certs·wsframe·tlsflag"]:::m5
  end
  subgraph BASE["기반"]
    syntax["syntax"]:::m1
    obs["obs: 로그, 마스킹, 지표, 관리 포트·관리 API"]:::m1
    clock["internal/clock"]:::m1
  end
  vbgw --> b2b
  vbgw --> mctl
  vbgwm --> mediasrv
  sipproxy --> proxy
  echobot --> UA
  echobot --> bot
  b2b --> UA
  b2b --> mctl
  b2b --> sbc
  b2b --> cdr
  proxy --> sbc
  media --> srtp
  media --> dtls
  media --> stun
  TP --> stun
  proxy --> txn
  proxy --> resolve
  UA --> auth
  UA --> sdp
  UA --> resolve
  UA --> txn
  mediasrv --> mctl
  mediasrv --> media
  mediasrv --> vbg
  bot --> media
  bot --> sdp
  txn --> shard
  txn --> TP
  TP --> syntax
  TP --> obs
  resolve --> syntax
  shard --> clock
  classDef m1 fill:#dbeafe,stroke:#1d4ed8,color:#111
  classDef m2 fill:#dcfce7,stroke:#15803d,color:#111
  classDef m3 fill:#fef3c7,stroke:#b45309,color:#111
  classDef m4 fill:#ede9fe,stroke:#6d28d9,color:#111
  classDef m5 fill:#fce7f3,stroke:#be185d,color:#111
  classDef m6 fill:#ccfbf1,stroke:#0f766e,color:#111
  classDef gap fill:#fee2e2,stroke:#b91c1c,color:#111,stroke-dasharray: 4 3
  classDef next fill:#f3f4f6,stroke:#6b7280,color:#111,stroke-dasharray: 4 3
```

범례: 파랑 = M1, 초록 = M2, 노랑 = M3, 보라 = M4, 분홍 = M5, 청록 = M6, 빨강 점선 = 계획했지만 미룸(D-17, P2).

`architecture.png`는 M3 시점(2026-11-19) 그림이다. 위 Mermaid가 최신이다.

### 1.2 VBGW 배치 (D-24, D-19)

```mermaid
flowchart LR
  pbx["PBX·SBC·트렁크"] -- SIP --> front["앞단 (Kamailio dispatcher 또는 DNS SRV)"]
  front -- SIP --> v1["vbgw (노드 1)"]
  front -- SIP --> v2["vbgw (노드 2)"]
  v1 -- "mctl (127.0.0.1/유닉스 소켓)" --> m1["vbgw-media a"]
  v1 -- mctl --> m2["vbgw-media b"]
  pbx -- RTP --> m1
  pbx -- RTP --> m2
  m1 -- "WebSocket 또는 gRPC (호마다 연결)" --> botE["봇 엔진"]
  m2 --> botE
  v1 -- "SIP (B 레그, REFER)" --> agent["상담사 (PBX 내선)"]
```

- 시그널링 한 개가 미디어 프로세스 여러 개를 쓴다(MCT-011). 새 호는 호가 가장 적은 미디어로, B 레그는 A 레그와 같은 미디어로 간다.
- 봇 엔진에는 미디어 프로세스가 클라이언트로 붙는다(D-27). 봇 엔진은 일반 부하 분산기 뒤에서 늘린다.
- 노드가 내려갈 때 앞단이 `/readyz`나 OPTIONS 503으로 새 호를 다른 노드로 보낸다. 진행 중 호는 아름다운 종료(D-36)로 내보낸다.

## 2. 패키지별 구현 영역

| 패키지 | 내용 | 마일스톤 | 요구사항 접두어 |
| --- | --- | --- | --- |
| `syntax` | 메시지 파서와 직렬화, 헤더 값, URI, 응답 만들기, 한도, 접기 처리 | M1 | SYN, URI |
| `transport` (UDP) | UDP 송수신, 응답 목적지 규칙(`received`/`rport`), 소켓 버퍼, 읽기 오류 처리 | M1 | TPT |
| `internal/shard`, `internal/clock` | 샤드 고루틴 루프, 타이머 휠, 가상 시계 | M1 | SHD, TMR |
| `transaction` | 네 가지 트랜잭션 상태기계, 매칭, 타이머, 큐 워터마크와 503, 소스별 속도 제한, 우아한 종료, 장애 격리 | M1 | ICT, IST, NICT, NIST, MAT, TMR, FLT, LIM, OPS |
| `obs` | 로그와 개인정보 마스킹, 카운터와 Prometheus 텍스트, `/healthz` `/readyz` `/metrics` | M1(연결은 M2 초반) | LOG, OPS |
| `ua` UAS·UAC·다이얼로그 | 요청 처리, 2xx 재전송과 ACK 매칭, 발신과 CANCEL, 인증 재시도, re-INVITE와 글레어, Record-Route 처리 | M2 | UAS, UAC, DLG |
| `auth` | Digest 클라이언트(MD5, SHA-256, SHA-512-256)와 서버(상태 없는 nonce, nc, 실패 제한) | M2 | AUT |
| `transport` (TCP) | 연결 관리, 프레이밍, 쓰기 고루틴, 소스별 연결 상한, `Mux`, 응답 경로 resolver | M2 | TCP, LIM |
| `sdp` | SDP 읽기·쓰기, Offer/Answer 협상기 | M3 | SDP, OAN |
| `media` | RTP, G.711, DTMF(RFC 4733), 미디어 세션, 지터 버퍼, RTCP, CN 수신 | M3 | RTP, COD, DTM, REL, JIT, RTC |
| `ua` 확장 | SDP 협상 연결, 100rel/PRACK, UPDATE, Session Timer | M3 | OAN, PRK, UPD, SST |
| `bot`, `cmd/echobot` | 같은 프로세스용 PCM 프레임 API와 시험용 콜봇 | M3 | REL |
| `ua` 구조 정리 | 역할별 대화 상태, 대화 중 요청 공통 계층(`usage*.go`), `uac_*.go` 분할 | M4 (S1) | (기존 ID) |
| `ua` 발신번호 | PAI 읽기(신뢰 경계 `TrustedPeers`), 발신 PAI·Privacy, 경계 밖으로 나가는 PAI 제거 | M4 | PAI |
| `resolve`, `transaction` `SendURI` | 자체 DNS 코덱, RFC 3263 해석(NAPTR, SRV, A/AAAA), 캐시, 일꾼 풀, 실패 서버 넘김, 큰 요청 TCP 전환 | M4 | RSV |
| `ua` 전환 | REFER 송수신, `Event: refer` NOTIFY, Replaces, 샤드 간 조회 | M4 | RFR, XSH |
| `b2b` | B2BUA 레그 쌍(같은 샤드), 헤더 정책, 응답·CANCEL·BYE 전달, 레그별 PRACK·세션 타이머, 고아 정리, 미디어 풀, 드레인·아름다운 종료 | M4 | B2B, HAA |
| `mctl`, `mediasrv`, `cmd/vbgw-media` | 제어 프로토콜(길이 접두 JSON, 하트비트 3초 D-29), 미디어 프로세스 서버, 포트 임대 | M4 | MCT |
| `media` 중계·녹취 | 두 세션 사이 RTP·DTMF 중계(SSRC·순서 번호 다시 쓰기), 녹취 탭, 2채널 WAV | M4 | ANC |
| `vbg` | 봇 세션(오디오 큐, 제어, 종료 예고), WebSocket·gRPC 클라이언트, 최소 protobuf, 규격 v0.3 | M4 | VBG |
| `proxy`, `cmd/sipproxy` | stateful proxy(§16), 포킹, Timer C, Max-Breadth, 이중 Record-Route, stateless proxy(§16.11) | M4 | PRX, FRK |
| `cmd/vbgw` | 시그널링 실행 파일: SIP, 호 정책, 미디어 풀, 관리 포트, 드레인 | M4 | VBG, HAA |
| `transport` TLS·WS, `internal/certs`, `internal/wsframe`, `internal/tlsflag` | SIP over TLS(인증서 다시 읽기, 클라이언트 인증서, sips), WebSocket·WSS(RFC 7118), 공통 플래그. TLS 대화의 Contact는 `;transport=tls`(또는 `-tls-contact sips`, D-47) | M5 (S1, S3) | TLS, WSK |
| `srtp`, `sdp` crypto, `mediasrv` | SRTP·SRTCP(AES-CM, HMAC-SHA1), SDES 키 교환, 방향별 재키 | M5 (S1) | SRT |
| `dtls`, `media` DTLS, `sdp` DTLS | DTLS 1.2(ECDHE-ECDSA-AES128-GCM, X25519·P-256, use_srtp, EMS, HelloVerifyRequest), SRTP 키 내보내기, SDP `UDP/TLS/RTP/SAVPF` 답과 재제안(지문, `a=setup`, mid, BUNDLE) | M6 (S4) | DTL |
| `stun`, `media` ICE | ICE-lite(점검 응답, 지명, 동의), rtcp-mux. 지명된 경로는 재시작 전까지 re-INVITE의 SDP 주소보다 앞선다 | M5 (S4) | ICE |
| `sbc` | 트렁크 매칭(출발지, TLS 도메인), 입장(동시 호, 속도), 헤더·번호 규칙, 코덱, 장비 프로파일, 토폴로지 은닉 키(D-45) | M5 (S2, S5) | SBC, CMP |
| `cdr` | 호 기록 JSON 줄, 회전, 훅(재시도, 배치), 닫힌 뒤 기록은 버리고 셈 | M5 (S2) | CDR |
| `obs` 관리 API, `internal/adminapi` | 토큰, 출발지별 속도 제한(토큰 검사보다 먼저), 감사 로그, `/calls` `/config` `/reload` `/drain` | M5 (S3) | ADM |
| `ua` 등록 | REGISTER 클라이언트(한 번에 한 건, 해제는 바인딩이 있을 수 있는 모든 상태에서), RFC 5626 Outbound, flow keepalive, INFO DTMF | M5 (S5) | REG, OUT, CMP |
| registrar, NAT 서버 기능 | 등록 서버 | **미구현**(D-17). 클라이언트만 M5 | REG, NAT |
| 소크 | 24시간 소크, 누수 그래프 | M5 뒤(D-35) | SOK |

## 3. 의존 규칙 (`test/depcheck`)

`test/depcheck/depcheck_test.go`의 표가 기준이다. 요약:

- `syntax`, `auth`, `sdp`, `media`, `mctl`, `internal/clock`, `vbg/pb`, `vbg/ws`, `vbg/grpc`는 다른 모듈 패키지를 가져오지 않는다.
- `transport` → `syntax`, `clock`, `obs`, `internal/certs`, `internal/wsframe`, `stun`. `transaction` → `syntax`, `transport`, `clock`, `shard`, `obs`. `resolve` → `syntax`.
- `srtp`, `stun`, `dtls`, `internal/certs`, `internal/wsframe`는 다른 모듈 패키지를 가져오지 않는다. `media` → `srtp`, `stun`, `dtls`. `dtls`는 `media`, `mediasrv`, `cmd/vbgw-media`, `cmd/echobot`만 가져온다. `sbc` → `syntax`. `cdr` → `obs`(마스킹 규칙만).
- `ua` → `resolve`, `auth`, `sdp`, `syntax`, `transport`, `transaction`, `shard`, `obs`. `ua`는 `media`를 모른다.
- `b2b` → `ua`, `sdp`, `syntax`, `shard`, `mctl`, `sbc`, `cdr`, `obs`. 미디어는 `mctl`로만 다룬다.
- `proxy` → `syntax`, `transaction`, `transport`, `resolve`, `shard`, `obs`, `sbc`. **UA 코드를 쓰지 않는다**(proxy는 스스로 트랜잭션 사용자다).
- `mediasrv` → `mctl`, `media`, `vbg`, `srtp`, `dtls`. `vbg` → `vbg/pb`, `vbg/ws`, `vbg/grpc`. `vbg/ws` → `internal/wsframe`.
- `cmd/vbgw`는 `media`·`vbg`·`mediasrv`를 링크하지 않고, `cmd/vbgw-media`는 SIP 패키지(`syntax`, `transport`, `transaction`, `ua`, `b2b`)를 링크하지 않는다.
- `bot` → `sdp`, `media`. `bot`과 `cmd/echobot`은 같은 프로세스 시험용으로 남는다.
- `tools/sipsim`은 스택 패키지를 하나도 쓰지 않는다(밖에서 검사하기 위해).
- 새 패키지는 표에 등록해야 CI가 통과한다.

## 4. 신호와 미디어 경계

M3까지는 SIP 신호와 RTP 미디어가 같은 프로세스에 있었고 `bot`과 `cmd/echobot`이 둘을 이었다. M4에서 VBGW는 두 프로세스로 나뉘었다(D-24, `media-process.md`).

- 경계는 `mctl`이다. 시그널링은 SDP 협상 결과(상대 주소, PT, ptime, DTMF PT)와 호 정책만 보내고, 미디어는 포트·세션·브리지·봇 연결을 가진다.
- 호 식별은 mctl 호 ID(`c-<세대>-<일련번호>`)로 한다. SIP Call-ID는 미디어 프로세스와 봇 엔진으로 가지 않는다.
- 미디어 프로세스가 죽으면 그 미디어의 호만 BYE로 정리되고(MCT-015), 다른 미디어의 호는 유지된다. 시그널링이 죽으면 미디어는 제어 채널 끊김 뒤 정해진 시간 안에 포트를 정리한다. 진행 중 호의 보존은 HA 2단계(D-19) 범위다.
- 운영 절차는 `operations-vbgw.md`, 제어 메시지는 `mctl-protocol.md`, 봇 연동은 `vbgw-protocol.md`.

## 5. M5에서 정한 경계 (게이트 검수 반영)

- **신뢰 경계와 발신자 신원**: PAI와 Remote-Party-ID는 같은 신원 주장으로 본다. `ua.StripPAI`가 신뢰 영역 밖 다음 홉으로 가는 메시지에서 둘을 함께 지운다. 프로파일 `pai+rpid`는 받은 PAI(신뢰 피어에서 온 것)로만 RPID를 만들고, From이나 `Privacy: id` 호로는 만들지 않는다.
- **SBC 입장**: proxy에서 트렁크에 맞지 않는 출발지는 우리 Route를 거친 대화 안 요청, ACK, CANCEL만 보낼 수 있다. To 태그가 있어도 우리 Route를 거치지 않은 INVITE는 새 호처럼 입장 검사를 받는다. 트렁크 슬롯은 최종 응답을 위로 보낼 때 반납한다(Timer L을 기다리지 않음).
- **번호 변환**: 들어오는 방향 규칙은 라우팅과 B 레그에 쓰는 사본에만 적용한다. 호출자에게 가는 응답과 호출자 대화는 호출자가 보낸 From/To를 그대로 쓴다(`ua.Call.Rewrite`, proxy는 위로 가는 응답에서 되돌림).
- **토폴로지 은닉**: 다중 인터페이스 proxy에서는 안쪽 인터페이스의 Record-Route도 토큰에 넣어 바깥에는 우리 항목 하나만 보인다. 응답에서는 [바깥, 안쪽, 상류…] 순서로 되돌린다.
- **미디어 목적지**: ICE 에이전트가 경로를 지명했으면 re-INVITE의 SDP 주소는 목적지를 바꾸지 않는다. ICE 재시작(자격 변경)만 지명을 지운다. SRTP는 방향별로 판단해, 상대만 키를 바꾸면 우리 송신 문맥과 인덱스를 유지한다.
- **CDR 종료 순서**: `Close` 뒤에 오는 기록(미디어 프로세스의 늦은 답)은 버리고 `cdr_dropped_total`로 센다.
- **DTLS-SRTP (M6 S4, D-57)**: 핸드셰이크와 키는 미디어 프로세스 안에서 끝난다. vbgw는 SDP의 지문과 `a=setup`만 다루고, mctl로는 우리 역할과 상대 지문만 보낸다(`DTLSArgs`). 인증서, 개인 키, master secret, SRTP 키는 미디어 프로세스 밖으로 나가지 않는다(DTL-008, DTL-011). 실패는 mctl `dtls_failed` 이벤트로 돌아와 BYE(`Reason: SIP;cause=488`)가 된다. re-INVITE는 지문과 역할이 같으면 연관을 유지한다(DTL-016).
- **SIGHUP**: 세 실행 파일 모두 SIGHUP을 항상 받는다. 다시 읽을 것이 없으면 아무것도 하지 않는다. 끝내기는 SIGTERM(드레인)과 SIGINT뿐이다.
