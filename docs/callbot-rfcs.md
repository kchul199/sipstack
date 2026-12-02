# 콜봇 인프라 연동을 위한 SIP/SDP/RTP 관련 RFC 표준 가이드

작성일: 2026-11-19  
대상: 콜봇(AI Voice Bot) 서비스 개발팀 및 콜 인프라(IP-PBX, SBC, 통신사 트렁크) 연동 엔지니어

---

## 1. 개요 및 연동 아키텍처

콜봇 서비스는 일반 웹 서비스와 달리 **실시간 양방향 음성 스트리밍(STT/TTS)**과 **엄격한 호 제어(교환기 연동)**가 필수적입니다. 본 문서는 콜봇이 전화 인프라와 연동할 때 구현 및 준수해야 하는 핵심 IETF RFC 표준을 정의하고 상호작용 규칙을 정리합니다.

```
+-----------------------------------------------------------------------------------+
|                              콜 인프라 (SBC / IP-PBX / 통신사 망)                  |
+-----------------------------------------------------------------------------------+
       │  ▲ [SIP Signaling] RFC 3261, 3262(PRACK), 4028(Timer), 3515(REFER)
       │  │                 RFC 3325(PAI), 3581(rport)
       ▼  │
+───────────────────────────────────────────────────────────────────────────────────+
|                           콜봇 SIP 스택 / UAS Core 계층                             |
|  - SIP 트랜잭션/다이얼로그 엔진 (RFC 3261, 6026)                                    |
|  - SDP Offer/Answer 엔진 (RFC 8866, 3264)                                          |
+───────────────────────────────────────────────────────────────────────────────────+
       │  ▲ [RTP Media & DTMF] RFC 3550(RTP), 3551(AVP), 4733(DTMF)
       │  │                    G.711(PCMU/PCMA) / Opus (RFC 7587)
       ▼  │
+───────────────────────────────────────────────────────────────────────────────────+
|                           미디어 및 AI 처리 계층 (Bot Core)                         |
|  - Inbound Audio Buffer ──▶ STT 엔진 (Speech-to-Text)                             |
|  - Outbound Audio Pump  ◀── TTS 엔진 (Text-to-Speech)                             |
|  - DTMF Digit Handler   ──▶ AI 시나리오 엔진 (키패드 입력 분기)                     |
+───────────────────────────────────────────────────────────────────────────────────+
```

---

## 2. 영역별 핵심 RFC 표준 요약

### 2.1 세션 제어 및 시그널링 (Signaling & Session Management)

#### [RFC 3261] SIP: Session Initiation Protocol (Core)
* **목적**: SIP 기본 세션 수립, 수정, 종료 프로토콜.
* **콜봇 핵심 역할**:
  * 인바운드 INVITE 수신 처리 및 아웃바운드 INVITE 발신.
  * `180 Ringing`, `200 OK`, `BYE`, `CANCEL` 처리.
  * 다이얼로그(Dialog) 관리: `Call-ID`, `From tag`, `To tag` 삼중 키 기반 통화 세션 추적.
* **주의사항**:
  * RFC 6026에 따라 INVITE 2xx 응답에 대한 ACK는 새 branch를 달고 엔드투엔드로 수신되므로 트랜잭션 매칭이 아닌 UAS 다이얼로그 레벨에서 매칭해야 함.

#### [RFC 3262] Reliability of Provisional Responses (100rel & PRACK)
* **목적**: 1xx 임시 응답(180, 183 등)에 대한 신뢰성 있는 전송(ACK 확인) 보장.
* **콜봇 핵심 역할 (Early Media / 컬러링 송출)**:
  * 통화가 연결(200 OK)되기 전 안내방송(Ringback Tone, 초기 안내 멘트)을 고객에게 들려줄 때 필수.
  * 통신사 망에서 `Require: 100rel`이 포함된 183 Session Progress를 보낼 때 콜봇이 `PRACK`으로 확인 응답을 주지 않으면 호가 취소됨.
* **핵심 헤더**:
  * `Supported: 100rel` (INVITE에 선언)
  * `Require: 100rel`, `RSeq: <시퀀스번호>` (183 응답에 포함)
  * `RAck: <RSeq번호> <CSeq번호> <메서드>` (PRACK 요청에 포함)

#### [RFC 4028] Session Timers in SIP
* **목적**: 네트워크 단절이나 단말기 방전 등으로 인해 발생하는 **"고스트 콜(Ghost/Zombie Call)"** 방지.
* **콜봇 핵심 역할**:
  * 고객이 비정상적으로 연결을 끊었을 때, 이를 감지하지 못하면 봇 엔진(STT/TTS 채널 라이선스 및 GPU/CPU)이 무한정 점유되는 심각한 자원 누수 발생.
  * 주기적인 re-INVITE 또는 UPDATE를 통해 호가 살아있는지 주기적으로 확인 (기본 권장 1800초, 최소 90초).
* **핵심 헤더**:
  * `Session-Expires: <초>;refresher=<uac|uas>`
  * `Min-SE: <최소초>`
  * `Supported: timer`

#### [RFC 3515] & [RFC 3891] SIP REFER Method & Replaces Header (Call Transfer)
* **목적**: 호 전환 (상담사 연결 / 콜 인계).
* **콜봇 핵심 역할**:
  * 봇이 고객과 상담 도중 *"상담사 연결이 필요합니다"*라는 의도가 감지되면, 콜센터 큐나 상담사 내선으로 호를 전달(Transfer).
  * **Blind Transfer**: 콜봇이 교환기/SBC로 `REFER`를 보내고, 대상 상담사 연결 요청 후 통화 종료.
  * **Attended Transfer**: 콜봇이 먼저 상담사와 통화 후, 고객 통화와 상담사 통화를 `Replaces` 헤더로 맞바꿈.
* **핵심 헤더**:
  * `Refer-To: <sip:agent@pbx.example.com>`
  * `Refer-To: <sip:agent@pbx.example.com?Replaces=call-id%3Bto-tag%3D...>`
  * `Event: refer` (진행 상황 NOTIFY 수신)

#### [RFC 3311] SIP UPDATE Method
* **목적**: 통화가 아직 최종 연결(200 OK)되기 전 또는 통화 도중에 다이얼로그 상태를 바꾸지 않고 세션 파라미터(SDP, Session Timer 등)를 갱신.
* **콜봇 핵심 역할**: Early dialog 상태에서 100rel과 함께 SDP 협상을 재수행할 때 사용.

#### [RFC 3323] & [RFC 3325] Privacy & P-Asserted-Identity (PAI)
* **목적**: 신뢰할 수 있는 네트워크(SBC-콜봇 구간) 내에서 발신자 실제 전화번호(CLI) 전달 및 익명화 제어.
* **콜봇 핵심 역할**:
  * 고객 인입 시 `From` 헤더가 `sip:anonymous@anonymous.invalid`로 가려져 있어도 `P-Asserted-Identity` 헤더를 파싱해 실제 고객 전화번호를 식별하여 CRM 연동.
  * 아웃바운드 콜봇 발신 시 대표 발신번호를 PAI에 명시하여 스팸 차단 방지.

---

### 2.2 미디어 협상 (SDP: Session Description Protocol)

#### [RFC 8866] (구 RFC 4566) SDP: Session Description Protocol
* **목적**: 멀티미디어 세션 파라미터 기술 (텍스트 기반).
* **필수 문법 및 순서 규칙**:
  * `v=` (버전, 항상 0)
  * `o=` (소유자 및 세션 ID)
  * `s=` (세션 이름)
  * `c=` (연결 IP 정보)
  * `t=` (시간, 0 0)
  * `m=` (미디어 타입, 포트, 프로토콜, 페이로드 번호)
  * `a=` (속성: rtpmap, fmtp, sendrecv, ptime 등)
* **주의사항**: SDP 라인의 알파벳 순서는 RFC에 명시된 순서를 엄격히 지켜야 하며, 위반 시 SBC에서 400 또는 구문 오류 처리됨.

#### [RFC 3264] An Offer/Answer Model with SDP
* **목적**: 두 엔드포인트 간의 SDP 교환 절차 규약.
* **콜봇 핵심 역할**:
  * **Early Offer**: INVITE에 SDP(Offer) 포함 ──▶ 200 OK(또는 183)에 봇의 SDP(Answer) 포함.
  * **Delayed Offer**: INVITE에 SDP 없음 ──▶ 200 OK에 봇의 SDP(Offer) 포함 ──▶ ACK에 고객 SDP(Answer) 수신.
  * **Hold / Mute 제어**:
    * AI 봇이 긴 검색이나 외부 API 연동 중 백그라운드 대기 음악 송출: `a=sendonly`
    * 고객 발화만 수신하고 봇 출력 중단: `a=recvonly`
    * 양방향 통화: `a=sendrecv`

---

### 2.3 실시간 오디오 및 텔레포니 이벤트 (RTP & Audio)

#### [RFC 3550] & [RFC 3551] RTP / RTCP (Real-time Transport Protocol)
* **목적**: 실시간 음성 패킷 전송 및 전송 품질 감시.
* **콜봇 핵심 역할**:
  * 음성 데이터(PCM)를 20ms(160바이트) 단위로 쪼개어 RTP 패킷으로 전송 및 수신.
  * 헤더 처리: Sequence Number(패킷 유실/역전 감지), Timestamp(동기화), SSRC(스트림 식별자).
  * 수신된 패킷을 지터 버퍼에 넣어 순서를 정렬한 뒤 STT 엔진으로 스트리밍.

#### [RFC 4733] (구 RFC 2833) RTP Payload for DTMF Digits, Telephony Tones
* **목적**: 전화 키패드(DTMF 0~9, *, #, A~D) 입력을 압축 손실 없이 RTP 패킷(Named Event)으로 전송.
* **콜봇 핵심 역할 (ARS / 번호 입력 필수)**:
  * 고객이 주민번호, 계좌번호, 생년월일, 메뉴 번호(1번, 2번 등)를 다이얼 패드로 입력할 때 음성 주파수(In-band) 대신 별도 RTP 페이로드(보통 PT 101)로 수신.
  * SDP 협상 예: `a=rtpmap:101 telephone-event/8000`, `a=fmtp:101 0-16`
  * 패킷 내 `End of Event (E)` 비트를 감지하여 키 입력 종료를 정확히 판별.

#### [RFC 7587] RTP Payload Format for the Opus Codec
* **목적**: 고음질, 가변 비트레이트 오디오 코덱 Opus 전송 규격.
* **콜봇 핵심 역할**:
  * 레거시 통신사 트렁크는 G.711(PCMU/PCMA, 8kHz)을 사용하지만, 최신 웹/모바일 앱 콜봇(WebRTC) 연동 시 16kHz~48kHz 고음질 Opus를 사용하여 STT 인식률을 대폭 향상시킴.

---

## 3. 콜봇 호 시나리오별 통신 흐름 (Call Flows)

### 3.1 인바운드 인입 + 100rel Early Media + 통화 연결
```text
[고객 / SBC]                                    [콜봇 SIP Stack]                 [Bot AI Core]
     │                                                 │                                │
     │── 1. INVITE (Offer SDP, Supported: 100rel) ────>│                                │
     │<─ 2. 100 Trying ────────────────────────────────│                                │
     │                                                 │── 3. OnInvite Call ───────────>│
     │                                                 │<─ 4. Play Early Ringback ──────│
     │<─ 5. 183 Session Progress ──────────────────────│                                │
     │      (Answer SDP, Require: 100rel, RSeq: 1)     │                                │
     │                                                 │                                │
     │── 6. PRACK (RAck: 1 1 INVITE) ─────────────────>│                                │
     │<─ 7. 200 OK (to PRACK) ─────────────────────────│                                │
     │                                                 │                                │
     │   ◀══════ [Early RTP Media: 통화연결음/안내멘트] ════════════════════════════════│
     │                                                 │                                │
     │                                                 │<─ 8. Accept Call ──────────────│
     │<─ 9. 200 OK (to INVITE, Supported: timer) ──────│                                │
     │── 10. ACK ─────────────────────────────────────>│                                │
     │                                                 │                                │
     │   ◀══════ [양방향 RTP 음성: 고객 발화(STT) ◀─▶ 봇 멘트(TTS)] ════════════════════▶│
     │   ◀────── [RFC 4733 DTMF 숫자 입력 감지] ────────────────────────────────────────│
```

### 3.2 상담사 호 전환 (Blind Transfer via REFER)
```text
[고객 / SBC]                                    [콜봇 SIP Stack]                 [상담사 교환기]
     │                                                 │                                │
     │   ◀══════ [고객과 콜봇 간 대화 중...] ═══════════│                                │
     │                                                 │                                │
     │                                                 │ (상담사 연결 분기 발생)         │
     │<─ 1. REFER (Refer-To: <sip:agent@pbx.local>) ───│                                │
     │── 2. 202 Accepted ─────────────────────────────>│                                │
     │                                                 │                                │
     │── 3. NOTIFY (100 Trying) ──────────────────────>│                                │
     │<─ 4. 200 OK (to NOTIFY) ────────────────────────│                                │
     │                                                 │                                │
     │────────────────── 5. INVITE ────────────────────────────────────────────────────>│
     │<───────────────── 6. 200 OK ─────────────────────────────────────────────────────│
     │────────────────── 7. ACK ───────────────────────────────────────────────────────>│
     │                                                 │                                │
     │── 8. NOTIFY (200 OK) ──────────────────────────>│                                │
     │<─ 9. 200 OK (to NOTIFY) ────────────────────────│                                │
     │                                                 │                                │
     │<─ 10. BYE ──────────────────────────────────────│                                │
     │── 11. 200 OK ──────────────────────────────────>│                                │
     │                                                                                  │
     │   ◀══════════════ [고객과 상담사 간 통화 연결] ════════════════════════════════════▶│
```
