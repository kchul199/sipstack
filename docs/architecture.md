# 전체 구조와 마일스톤별 구현 영역

작성 2026-11-19. 모듈 `sipstack`(Go, 외부 의존 없음). 아래 그림의 색은 그 부분이 어느 마일스톤에서 구현됐는지를 뜻한다. 의존 방향은 위에서 아래로만 허용되고 `test/depcheck`가 CI에서 검사한다.

## 1. 구조도

```mermaid
flowchart TB
  subgraph APP["응용 (실행 파일과 도구)"]
    echobot["cmd/echobot 콜봇 시험기"]:::m3
    echouas["cmd/echouas 시험 UAS"]:::m2
    sipsim["tools/sipsim 시험 도구"]:::m1
    vbgw["VBGW 서비스 (콜봇 연동)"]:::next
  end
  subgraph BOT["콜봇 면"]
    bot["bot 오디오 API"]:::m3
  end
  subgraph UA["ua: 호 처리 (UAC, UAS, 다이얼로그)"]
    uas["UAS 코어: 요청 처리, 2xx 재전송, ACK 매칭"]:::m2
    uac["UAC 코어: 발신, CANCEL, 인증 재시도"]:::m2
    dlg["다이얼로그, re-INVITE, 글레어"]:::m2
    prack["100rel/PRACK"]:::m3
    upd["UPDATE, Session Timer"]:::m3
    oan["Offer/Answer 연결"]:::m3
  end
  subgraph MID["프로토콜 보조"]
    auth["auth: Digest 클라이언트와 서버"]:::m2
    sdp["sdp: 파서, 작성, Offer/Answer"]:::m3
    reg["REGISTER 클라이언트, registrar, NAT 대응"]:::gap
  end
  subgraph MEDIA["미디어"]
    media["media: RTP, RTCP, 지터 버퍼, G.711, DTMF, 세션"]:::m3
    relay["릴레이, latching"]:::next
  end
  subgraph TXN["transaction (RFC 3261 §17)"]
    txn["ICT, IST, NICT, NIST, 매칭, 타이머, 과부하 제어"]:::m1
    shard["internal/shard: 샤드 루프, 타이머 휠"]:::m1
  end
  subgraph TP["transport"]
    udp["UDP, 응답 경로 규칙"]:::m1
    tcp["TCP, Mux, 응답 경로 resolver"]:::m2
    tls["TLS, WebSocket"]:::next
  end
  subgraph BASE["기반"]
    syntax["syntax: 메시지, 헤더, URI, 빌더"]:::m1
    obs["obs: 로그, 마스킹, 지표, 관리 포트"]:::m1
    clock["internal/clock"]:::m1
  end
  bot --> media
  bot --> sdp
  echobot --> bot
  echobot --> UA
  UA --> auth
  UA --> sdp
  UA --> txn
  txn --> shard
  txn --> TP
  TP --> syntax
  TXN --> obs
  TP --> obs
  shard --> clock
  classDef m1 fill:#dbeafe,stroke:#1d4ed8,color:#111
  classDef m2 fill:#dcfce7,stroke:#15803d,color:#111
  classDef m3 fill:#fef3c7,stroke:#b45309,color:#111
  classDef gap fill:#fee2e2,stroke:#b91c1c,color:#111,stroke-dasharray: 4 3
  classDef next fill:#f3f4f6,stroke:#6b7280,color:#111,stroke-dasharray: 4 3
```

그림 파일: `architecture.png`(같은 내용).

범례: 파랑 = M1, 초록 = M2, 노랑 = M3, 빨강 점선 = M2 범위지만 아직 없음, 회색 점선 = M4 이후.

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
| `media` | RTP, G.711, DTMF(RFC 4733), 미디어 세션, 지터 버퍼, RTCP | M3 | RTP, COD, DTM, REL, JIT, RTC |
| `ua` 확장 | SDP 협상 연결, 100rel/PRACK, UPDATE, Session Timer | M3 | OAN, PRK, UPD, SST |
| `bot`, `cmd/echobot` | 콜봇용 PCM 프레임 API와 시험용 콜봇 | M3 | REL |
| REGISTER, registrar, NAT | 등록 클라이언트와 서버, 저장 주소로 역방향 요청 | M2 범위, **미구현**. IP 트렁크 우선, 등록은 확장(D-13) | REG, NAT |
| 요청 경로 resolver, proxy, B2BUA | RFC 3263 요청 경로, 포킹, 레그 매핑, 미디어 앵커링 | M4 | RSV 외 |
| TLS, WebSocket, SRTP, ICE, SBC 정책 | | M5 | |

## 3. 의존 규칙 (`test/depcheck`)

- `syntax`, `auth`, `sdp`, `media`, `internal/clock`은 다른 모듈 패키지를 가져오지 않는다.
- `transport` → `syntax`, `clock`, `obs`. `transaction` → `syntax`, `transport`, `clock`, `shard`, `obs`.
- `ua` → `auth`, `sdp`, `syntax`, `transport`, `transaction`, `shard`, `obs`. `ua`는 `media`를 모른다.
- `bot` → `sdp`, `media`. 실행 파일이 `ua`와 `bot`을 엮는다.
- 새 패키지는 표에 등록해야 CI가 통과한다.

## 4. 신호와 미디어 경계

SIP 신호(`ua`, `transaction`, `transport`)와 RTP 미디어(`media`)는 같은 프로세스지만 서로 가져오지 않는다. 둘을 잇는 것은 SDP(`sdp`)와 응용 코드(`bot`, `cmd/echobot`)다. 미디어를 별도 프로세스로 뗄 수 있는지는 M4 미디어 앵커링 전에 결정한다(기획안 "방침과 구현의 차이").
