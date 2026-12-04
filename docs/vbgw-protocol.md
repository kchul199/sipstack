# VBGW 봇 엔진 연동 규격 v0 (초안)

작성 2026-12-02 (S1-03). 결정 D-18(WebSocket과 gRPC, 8 kHz 16비트 raw PCM, 규격은 우리가 정의), D-23(토큰 인증, TLS는 M5), D-24(봇 엔진은 미디어 프로세스에 붙는다). 요구사항은 `requirements/m4.md` 11.8(VBG). gRPC 정의는 `vbg/vbgw.proto`.

상태: **v0 승인 (2026-12-02, D-30), v0.2 승인 (2026-12-02, D-33: transfer `mode:"attended"`), v0.3 승인 (2026-12-02, D-36: `shutdown` 예고), v0.4 임시 적용 (2026-12-04, D-54: 16 kHz, `end.q850`, `start` 착신 전환 필드).** 바꿀 때는 10장의 규칙을 따른다. 연결 방향 D-27, 호 수락 시점 D-28.

## 1. 역할과 연결 방향

```
발신자 ─SIP/RTP─ PBX/SBC ─SIP─ vbgw(시그널링) ─mctl─ vbgw-media ─WS 또는 gRPC─ 봇 엔진
                         └──────────RTP──────────────┘
```

- **연결은 게이트웨이(vbgw-media)가 건다.** 봇 엔진이 WebSocket 서버 또는 gRPC 서버이고, 게이트웨이는 클라이언트다. 호 하나에 연결(WebSocket) 또는 스트림(gRPC) 하나를 연다.
  - 이유: 호가 생길 때 게이트웨이가 봇 엔진을 부르는 것이 자연스럽고, 봇 엔진은 일반적인 부하 분산기 뒤에서 늘릴 수 있다. 같은 업계 연동(미디어 스트리밍 API류)도 대부분 이 방향이다.
  - M4 계획 초안의 "게이트웨이가 서버"를 이 방향으로 바꿨다(D-27).
- 봇 엔진 주소는 설정으로 준다. 예: `ws://bot.local:8080/v0/session`, `grpc://bot.local:9090`(h2c). 주소를 여러 개 주면 차례로(라운드 로빈) 쓰고, 연결 실패한 주소는 30초 동안 건너뛴다.
- 연결 제한 시간은 3초다(VBG-010). 이 안에 연결과 `start` 전송이 끝나야 호를 받는다(4장).

## 2. 세션 모델

한 호가 한 세션이다. 두 전송(WebSocket, gRPC)이 같은 메시지 집합을 쓴다.

### 2.1 게이트웨이 → 봇

| 메시지 | 언제 | 필드 |
| --- | --- | --- |
| `start` | 연결 직후 첫 메시지, 한 번 | `session_id`(게이트웨이가 만든 불투명 ID), `direction`(`inbound`, `outbound`), `from`, `to`(번호 또는 SIP URI 사용자부), `caller_id_source`(`pai`, `from`), `privacy`(true면 `from`은 빈 문자열), `audio`(`{"encoding":"pcm16le","rate":8000,"channels":1,"frame_ms":20}`), `headers`(허용 목록의 SIP 헤더, 기본 비어 있음), `version`(`"0.4"`), 선택 `diverted_from`·`diversion_reason`(0.4, 착신 전환된 호: 원래 향하던 번호와 이유. `Diversion`의 마지막 항목, 없으면 `History-Info`) |
| 오디오 | 20 ms마다 | PCM 한 프레임(8 kHz 320바이트, 16 kHz 640바이트, 3장). 발신자 쪽 소리다 |
| `dtmf` | 발신자 DTMF 하나가 끝날 때 | `digit`(`0`~`9`, `*`, `#`, `A`~`D`), `duration_ms` |
| `mark` | 봇이 보낸 `mark` 지점까지 재생했을 때 | `name` |
| `transfer_result` | 봇의 `transfer` 결과 | `ok`, `sip_code`, `reason` |
| `shutdown` (0.3) | 게이트웨이가 멈추는 중(드레인), 세션마다 한 번 | `deadline_ms`(이 안에 끝내 달라는 시간, 기본 60000), `reason`(`gateway_shutdown`) |
| `end` | 세션 마지막 메시지, 한 번 | `reason`(7장 표), `sip_code`(있으면), `q850`(0.4, 상대가 `Reason: Q.850;cause=N`을 줬으면 N) |

### 2.2 봇 → 게이트웨이

| 메시지 | 뜻 | 필드 |
| --- | --- | --- |
| 오디오 | 발신자에게 재생할 소리 | 프레임 크기(320 또는 640바이트)의 배수, 최대 16000바이트 |
| `clear` | 재생 대기 중인 소리를 모두 버린다(끼어들기) | 없음 |
| `mark` | 재생 큐의 이 위치에 표시를 둔다. 재생이 여기에 닿으면 게이트웨이가 같은 이름으로 `mark`를 보낸다. `clear`로 버려진 표시는 즉시 `mark`를 보낸다(버려졌음을 알리는 `cleared: true`) | `name`(64바이트 이하) |
| `transfer` | 호를 넘긴다 | `target`(SIP URI 또는 번호), `mode`(`refer`, `bridge`, `attended`(0.2)), 선택 `headers` |
| `send_dtmf` | 발신자 쪽으로 DTMF를 보낸다(RFC 4733) | `digits`(최대 32자), `duration_ms`(기본 100) |
| `hangup` | 호를 끊는다 | `reason`(자유 문자열, 로그용 64바이트 이하) |

모르는 메시지 종류와 모르는 필드는 무시하고 센다(VBG-005). 그래서 같은 주 버전 안에서 필드를 더해도 서로 깨지지 않는다.

### 2.3 상태

```
연결 중 ──(연결, start 송신)──▶ 진행 ──(end 송신 또는 봇 hangup)──▶ 닫힘
   │                              │
   └──3초 초과/실패──▶ 실패        └──연결 끊김──▶ 정책(VBG-010)
```

- 진행 중에만 오디오와 제어 메시지가 오간다. `start` 전에 봇이 보낸 메시지는 버린다.
- `end`를 보낸 뒤 게이트웨이는 WebSocket close(1000) 또는 gRPC 스트림 종료(half-close 후 상태 OK)를 한다.

## 3. 오디오

| 항목 | 값 |
| --- | --- |
| 형식 | 리니어 PCM, 부호 있는 16비트, 리틀엔디언, 모노, 8000 Hz(기본) 또는 16000 Hz(0.4) |
| 프레임 | 20 ms = 160샘플 = 320바이트(8 kHz), 320샘플 = 640바이트(16 kHz) |
| 속도 정하기 (0.4) | 게이트웨이가 `start.audio.rate`로 알린다(`vbgw-media -bot-rate`, 기본 8000). 봇은 그 속도로 보내고 받는다. `audio`가 없거나 `rate`가 없으면 8000이다(0.3 이하와 같다) |
| 게이트웨이 → 봇 | 정확히 한 프레임씩 실시간(초당 50개)으로 보낸다. RTP가 끊긴 구간은 무음 프레임으로 채워 시간 축을 유지한다. 지터 버퍼를 지난 소리다 |
| 봇 → 게이트웨이 | 프레임 크기의 배수(최대 16000바이트)를 실시간보다 빨리 보내도 된다. 게이트웨이가 재생 큐에 넣고 20 ms마다 하나씩 RTP로 낸다 |
| 재생 큐 상한 | 기본 10초(500프레임). 큐가 차면 게이트웨이가 **읽기를 멈춘다**(TCP·HTTP/2 흐름 제어로 봇의 송신이 기다린다). 버리지 않는다 |
| 봇 쪽 큐 상한 | 기본 1초(50프레임). 봇이 느려 차면 **가장 오래된 프레임을 버리고 센다**(VBG-004). 실시간 소리라 늦은 것은 쓸모가 없다 |
| 재생 큐가 빌 때 | RTP 무음 프레임을 낸다. DTX 설정이면 보내지 않는다 |
| 코덱 | 게이트웨이가 G.711(PCMU, PCMA)·G.722와 PCM을 바꾼다. 봇은 코덱을 모른다. 16 kHz 봇에 G.711 레그는 2배로 늘려서, 8 kHz 봇에 G.722 레그는 저역 통과 뒤 줄여서 준다. G.722 레그와 16 kHz 봇일 때 광대역이 그대로 간다 |

## 4. 호 흐름

**받는 호 (inbound)**

1. INVITE를 받는다. 시그널링이 미디어 프로세스를 고르고 포트를 받는다(mctl `alloc`).
2. 미디어가 봇 엔진에 연결하고 `start`를 보낸다(mctl `start`). 3초 안에 안 되면 시그널링은 정책대로 503으로 거절하거나 다른 곳으로 넘긴다.
3. 시그널링이 200(SDP answer)을 보낸다. ACK가 오면 미디어가 RTP 송신을 시작한다.
4. 오디오와 제어가 오간다.
5. 발신자 BYE → 미디어가 `end{reason:"caller_hangup"}`를 보내고 닫는다. 봇 `hangup` → 시그널링이 BYE를 보내고 `end{reason:"bot_hangup"}`.

**거는 호 (outbound)**: 앱이 호를 건다 → 상대가 응답(2xx)하면 `start{direction:"outbound"}` → 이후 같다. 상대가 응답하기 전에는 세션을 열지 않는다.

**주의 깊은 전환 (0.2, 2026-12-02 추가)**: 봇 `transfer{mode:"attended"}` → 게이트웨이가 먼저 상담사에게 건다(상담 호, 발신자는 그동안 봇과 있다) → 상담사가 받으면 발신자 쪽에 REFER를 보내고, Refer-To에 상담 호를 가리키는 `Replaces`를 싣는다(RFC 3891) → 발신자 쪽이 상담사에게 새 INVITE(Replaces)를 보내 상담 호를 대신한다 → NOTIFY 200이면 `transfer_result{ok:true}`와 `end{reason:"transferred"}`. 상담사가 받지 않거나 REFER가 실패하면 상담 호를 끊고 `transfer_result{ok:false}`, 발신자는 봇과 계속 있다.

**전환**: 봇 `transfer{mode:"refer"}` → 시그널링이 REFER(RFR) → 결과를 `transfer_result`로 알림 → 성공이면 BYE와 `end{reason:"transferred"}`. `mode:"bridge"`는 B2BUA로 상담사 레그를 붙이고, 봇 세션은 `end{reason:"bridged"}`로 닫는다(봇이 브리지 뒤에도 듣는 모드는 v0에 없다).

**드레인 (0.3, 2026-12-02 추가)**: 게이트웨이가 SIGTERM을 받으면 새 호를 받지 않고, 진행 중 봇 세션마다 `shutdown{deadline_ms}`를 보낸다. 봇은 지금 차례를 마치고 마무리 인사 뒤 `hangup`을 보내거나, 상담사로 `transfer`를 요청한다(드레인 중에도 처리한다). `deadline_ms`가 지나도 세션이 남아 있으면 게이트웨이가 `end{reason:"gateway_shutdown"}`을 보내고 발신자에게 종료 안내를 들려준 뒤 BYE로 끝낸다. `shutdown`을 모르는 봇(0.2 이하)은 무시하면 된다(protobuf: 모르는 oneof, JSON: 모르는 `type`). 그 경우도 결과는 같다(시간이 되면 안내 후 종료).

## 5. WebSocket 바인딩 (RFC 6455)

- 게이트웨이가 HTTP/1.1 Upgrade 요청을 보낸다.
  ```
  GET /v0/session HTTP/1.1
  Host: bot.local:8080
  Upgrade: websocket
  Connection: Upgrade
  Sec-WebSocket-Key: <16바이트 무작위 Base64>
  Sec-WebSocket-Version: 13
  Sec-WebSocket-Protocol: vbgw.v0
  Authorization: Bearer <토큰>
  ```
- 101이 아니거나, `Sec-WebSocket-Accept`가 맞지 않거나, `Sec-WebSocket-Protocol`이 `vbgw.v0`이 아니면 연결 실패다.
- **텍스트 프레임 = JSON 제어 메시지 하나**, **바이너리 프레임 = 오디오**. 제어 메시지는 `{"type":"start", ...}`처럼 `type` 필드로 구분한다.
- 게이트웨이가 보내는 프레임은 마스크한다(프레임마다 새 무작위 키). 봇이 보내는 프레임에 마스크가 있으면 1002로 닫는다.
- 게이트웨이는 10초마다 ping을 보내고, 30초 동안 아무것도 받지 못하면 닫는다. 봇의 ping에는 pong으로 답한다.
- 메시지 크기 상한 64 KiB(넘으면 1009).

예:
```json
{"type":"start","session_id":"s-7f3a","direction":"inbound","from":"","to":"1588xxxx","caller_id_source":"pai","privacy":true,"audio":{"encoding":"pcm16le","rate":8000,"channels":1,"frame_ms":20},"headers":{},"version":"0.1"}
{"type":"dtmf","digit":"5","duration_ms":120}
{"type":"transfer","target":"sip:1002@pbx.local","mode":"refer"}
{"type":"end","reason":"caller_hangup","sip_code":0}
```

## 6. gRPC 바인딩

- HTTP/2. TLS 없는 h2c(prior knowledge)다(D-23). 메서드 `/vbgw.v0.Bot/Session`, 양방향 스트림 하나가 한 호다.
- 요청 헤더: `content-type: application/grpc`, `te: trailers`, `authorization: Bearer <토큰>`. `grpc-timeout`은 보내지 않는다(호 길이를 모른다). 호가 끝나면 게이트웨이가 스트림을 닫는다.
- 메시지는 `vbg/vbgw.proto`의 `GatewayMessage`(게이트웨이 → 봇)와 `BotMessage`(봇 → 게이트웨이)이고, 2장의 메시지가 `oneof` 하나씩이다. 오디오는 `Audio.pcm` 바이트 필드다.
- 압축은 쓰지 않는다(`grpc-encoding` 없음). 압축 표시가 1인 메시지를 받으면 스트림을 끝낸다.
- 봇 엔진이 `grpc-status`를 0이 아닌 값으로 끝내면 연결 끊김과 같이 처리한다(VBG-010). `grpc-message`는 로그에 남긴다(길이 제한, 번호 마스킹).

## 7. 종료 원인 (`end.reason`)

| reason | 뜻 |
| --- | --- |
| `caller_hangup` | 상대가 BYE |
| `bot_hangup` | 봇이 `hangup` |
| `transferred` | REFER 전환 성공 |
| `bridged` | B2BUA로 상담사에 연결, 봇 세션은 끝 |
| `rx_timeout` | 수신 무음(D-14, 기본 30초) |
| `session_timer` | 세션 타이머 만료 |
| `media_error` | 미디어 프로세스 오류 |
| `gateway_shutdown` | 드레인 시간 초과(`shutdown`의 `deadline_ms`가 지남) |
| `protocol_error` | 봇이 규격을 어김(크기, 형식) |

## 8. 인증과 보안 (M4)

- 토큰: 설정한 공유 토큰 하나(봇 엔진 주소마다 다를 수 있다). WebSocket은 `Authorization` 헤더, gRPC는 `authorization` 메타데이터에 `Bearer <토큰>`으로 싣는다.
- 봇 엔진이 401(WebSocket) 또는 `UNAUTHENTICATED`(gRPC)로 거부하면 설정 오류로 보고 경보 지표를 올린다.
- TLS(`wss`, gRPC over TLS)는 M5다. M4는 루프백 또는 사설망 전제다.
- 게이트웨이는 토큰, 전화번호, SIP URI 사용자부를 로그에 쓰지 않는다. 봇 엔진에는 번호를 준다(CRM 조회에 필요). 표시 제한 호는 `from`을 비운다.

## 9. 상한 (기본값)

| 항목 | 값 | 넘으면 |
| --- | --- | --- |
| 미디어 프로세스당 봇 세션 | 동시 호 상한과 같음 | 새 호 거절 |
| 메시지 크기 | 64 KiB | 1009 또는 스트림 종료 |
| 제어 메시지 | 초당 50개 | 세션 종료(`protocol_error`) |
| 재생 큐 | 10초 | 읽기 정지(흐름 제어) |
| 봇 쪽 큐 | 1초 | 오래된 것 버림, 셈 |
| `mark` 대기 | 64개 | 가장 오래된 것을 `cleared`로 알림 |
| `send_dtmf` | 32자 | 거부, 셈 |

## 10. 버전

- 이 문서는 v0이다(현재 0.4: 0.2 transfer `mode:"attended"`, 0.3 `shutdown` 예고. `vbgw.proto` `GatewayMessage` 7번 `Shutdown{deadline_ms=1, reason=2}`. 0.4 `start.audio.rate` 16000, `End` 3번 `q850`, `Start` 10번 `diverted_from`·11번 `diversion_reason`). `start.version`은 `"0.<부>"`로, 부 버전은 필드를 더할 때 올린다. 받는 쪽은 모르는 필드를 무시한다.
- 의미를 바꾸거나 필드를 지우면 주 버전을 올리고 경로(`/v1/session`, `vbgw.v1.Bot`)를 바꾼다. 게이트웨이는 설정한 주 버전만 쓴다.

## 11. 결정과 남은 것

- 연결 방향(1장): 게이트웨이가 클라이언트, 봇 엔진이 서버(D-27).
- 호 수락 시점(4장): 봇 연결과 `start`가 끝난 뒤 200, 그 사이 최대 3초 벨 소리(D-28).
- 남은 것: 브리지 뒤 봇 청취. v0에서는 `bridge` 뒤 봇 세션을 닫는다. 상담사 통화를 봇이 계속 듣는(요약·코칭) 모드가 필요하면 v0.x에 더한다.
