# 1. 구조

원본: 저장소 `docs/architecture.md`, `docs/media-process.md`, `docs/mctl-protocol.md`, `docs/vbgw-protocol.md`. 패키지 구조 그림은 `docs/architecture.png`를 이 페이지에 첨부한다.

## 1.1 계층

의존은 위에서 아래로만 허용하고, CI의 `test/depcheck`가 검사한다.

| 계층 | 패키지 | 하는 일 |
| --- | --- | --- |
| 실행 파일 | `cmd/vbgw`, `cmd/vbgw-media`, `cmd/sipproxy`, `cmd/echobot`, `cmd/echouas` | 플래그, 조립, 관리 포트 |
| 호 제어 | `b2b`, `proxy`, `sbc`, `cdr` | B2BUA 레그 쌍, proxy와 포킹, 트렁크 정책·프로파일, 호 기록 |
| UA | `ua`, `auth` | UAS, UAC, 다이얼로그, re-INVITE, UPDATE, PRACK, 세션 타이머, REFER, Replaces, 등록, Digest |
| 트랜잭션 | `transaction`, `resolve` | RFC 3261 §17 상태 기계, 샤드, 상한과 503, RFC 3263 DNS |
| 전송 | `transport` | UDP, TCP, TLS, WebSocket, 응답 경로 규칙 |
| 메시지 | `syntax`, `sdp` | SIP 파서와 직렬화, SDP와 Offer/Answer |
| 미디어 | `media`, `srtp`, `dtls`, `stun` | RTP, RTCP, 코덱(G.711, G.722), DTMF, 지터 버퍼, 중계, 녹취, SRTP, DTLS 1.2, ICE-lite |
| VBGW 전용 | `mctl`, `mediasrv`, `vbg`, `bot` | 시그널링↔미디어 제어, 미디어 프로세스 서버, 봇 엔진 클라이언트 |
| 공통 | `obs`, `internal/*` | 로그와 마스킹, 지표, 헬스, 시계, 샤드 루프, 인증서 |

주요 규칙:
- 제품 코드에는 외부 모듈이 없다(표준 라이브러리만).
- `ua`는 `media`를 모른다. `b2b`는 미디어를 `mctl`로만 다룬다.
- `proxy`는 `ua`를 쓰지 않는다(스스로 트랜잭션 사용자다).
- `vbgw`는 미디어·봇 코드를, `vbgw-media`는 SIP 코드를 링크하지 않는다.
- 샤드 고루틴에서는 네트워크, DNS, 디스크를 기다리지 않는다.
- 모든 큐와 표에 상한이 있고, 넘치면 버리고 센다(또는 503).

## 1.2 VBGW 배치

```
[PBX·SBC·트렁크]
   │ SIP                         │ RTP
   ▼                             │
[앞단: Kamailio 또는 DNS SRV]    │
   │ SIP                         │
   ▼                             ▼
[vbgw 노드 1, 2 ...] ──mctl──> [vbgw-media a, b ...]
   │                    (루프백·유닉스 소켓)
   │ SIP(B 레그, REFER)          │ WebSocket 또는 gRPC(호마다)
   ▼                             ▼
[상담사(PBX 내선)]             [봇 엔진]
```

- 시그널링 프로세스 하나가 미디어 프로세스 여러 개를 쓴다. 새 호는 호가 가장 적은 미디어로 가고, B 레그는 A 레그와 같은 미디어로 간다.
- 봇 엔진에는 미디어 프로세스가 클라이언트로 붙는다. 봇 엔진은 일반 부하 분산기 뒤에서 늘린다.
- 노드를 내릴 때 앞단이 `/readyz`나 OPTIONS 503을 보고 새 호를 다른 노드로 보낸다. 진행 중인 호는 드레인으로 내보낸다.

## 1.3 신호와 미디어 경계

- 경계는 `mctl`(길이 접두 JSON, 하트비트 3초)이다. 시그널링은 SDP 협상 결과와 호 정책만 보낸다. 미디어 프로세스가 포트, 세션, 브리지, 봇 연결을 가진다.
- SIP Call-ID는 미디어 프로세스와 봇 엔진으로 가지 않는다. 호는 mctl 호 ID로 식별한다.
- 미디어 프로세스가 죽으면 그 프로세스의 호만 BYE로 정리되고 다른 호는 유지된다. 시그널링이 죽으면 미디어 프로세스는 제어 채널이 끊긴 뒤 정해진 시간 안에 포트를 정리한다.
- DTLS-SRTP의 핸드셰이크와 키는 미디어 프로세스 안에서 끝난다. 인증서, 개인 키, SRTP 키는 미디어 프로세스 밖으로 나가지 않는다.

## 1.4 봇 엔진 연동

- 방식: WebSocket 또는 gRPC, 호마다 연결 하나. 게이트웨이가 연결을 건다.
- 오디오: 16비트 raw PCM, 8 kHz 또는 16 kHz(`vbgw-media -bot-rate`).
- 규격: `docs/vbgw-protocol.md` v0.4, `vbg/vbgw.proto`. 시작(start)에 발신·착신 정보와 착신 전환 정보, 끝(end)에 Q.850 원인을 싣는다.
- 봇은 재생 취소(`clear`, 끼어들기), 재생 표시(`mark`), 전환(`transfer`), DTMF 보내기(`send_dtmf`), 끊기(`hangup`)를 보낼 수 있다.

## 1.5 개인정보

로그, 지표, 덤프, CDR에 전화번호, URI 사용자부, 토큰, 키 재료(SRTP 키, 개인 키, ICE 비밀번호)를 그대로 남기지 않는다. 규칙은 `docs/log-sanitizing.md`, 구현은 `obs/mask.go`.
