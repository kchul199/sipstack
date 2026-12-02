# 콜봇 인프라 연동 기능 요구사항 명세서 (최소 기능 단위 완전판)

작성일: 2026-11-19  
문서 목적: 콜봇(AI Voice Bot) 서비스와 콜 인프라(IP-PBX, SBC, 통신사 트렁크) 간의 SIP/SDP/RTP 연동에 언급된 **16개 전체 RFC 표준**에 대한 최소 기능 단위 요구사항 정의 및 검수 기준 수립.

> **통합 상태 (2026-12-02, 결정 D-25).** 이 문서는 입력 자료로 남긴다. 기준 요구사항은 `docs/requirements/`(reqcheck 대상)이고, 이 문서의 ID는 저장소 ID와 겹치지 않게 `CB-` 접두어로 바꿨다. 항목별 대응과 정정은 16장에 있다.

---

## 1. 작성 원칙 및 기준

1. **최소 기능 단위**: "~한다"로 끝나는 하나의 독립적인 문장으로 작성하며, 두 가지 동작을 접속사로 결합하지 않는다.
2. **명확한 입출력**: 모든 요구사항은 입력과 기대 결과가 구체적인 값, 헤더, 상태 코드로 정의된다.
3. **독립 검증 가능성**: 가짜 전송(Fake Transport)과 가상 시계(Fake Clock)를 사용하여 단위별로 단독 테스트가 가능해야 한다.
4. **RFC 근거**: 모든 항목은 IETF RFC의 해당 절(Section)을 명시한다.
5. **검수 유형 약어**:
   - `U`: 단위 테스트(Unit Test)
   - `T`: 상태머신 전이 행 테스트(가상 시계 활용)
   - `L`: 루프백 통합 테스트(Loopback Test)
   - `I`: 실제 장비(SBC/PBX) 상호운용 테스트
   - `B`: 벤치마크 및 성능 측정

---

## 2. SIP 기본 시그널링 및 대칭 전송 (접두어: SIG, 근거: RFC 3261, 6026, 4320, 3581)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-SIG-001 | UAS는 인바운드 INVITE 수신 시 홉 간 전송 지연을 방지하기 위해 100 Trying 응답을 즉시 송신한다. | RFC 3261 §17.2.1 | U | INVITE 유입 즉시 상태코드 100 응답이 방출됨. |
| CB-SIG-002 | UAS는 발신측 Via 헤더에 `;rport` 파라미터가 포함되어 있으면 패킷의 실제 수신 UDP 소스 포트를 rport 값으로 채워 넣는다. | RFC 3581 §4 | U | 응답 Via 헤더에 `;rport=<수신포트>`가 정확히 설정됨. |
| CB-SIG-003 | UAS는 발신측 Via의 sent-by 주소와 실제 IP가 다를 경우 실제 수신 IP를 `received` 파라미터로 강제 설정한다. | RFC 3581 §4 | U | 클라이언트가 조작한 received 파라미터를 무시하고 실제 IP가 기록됨. |
| CB-SIG-004 | UAS는 INVITE 2xx 응답을 보낸 후 ACK가 도착하기 전까지 수신된 INVITE 재전송에 대해 동일 2xx 응답을 재전송한다. | RFC 6026 §8.7 | T | Accepted 상태에서 수신된 INVITE 재전송에 즉시 2xx가 재송출됨. |
| CB-SIG-005 | UAS는 NIST(Non-INVITE 서버 트랜잭션)에서 100 Trying 이외의 다른 1xx 임시 응답을 생성하지 않는다. | RFC 4320 §4.1 | U | BYE나 OPTIONS에 대해 180/183 응답 생성을 시도할 경우 오류 반환. |
| CB-SIG-006 | UAS는 NIST 트랜잭션에서 타이머 만료 시 408 Request Timeout 응답을 송신하지 않고 내부적으로 조용히 종료한다. | RFC 4320 §4.2 | T | NIST 만료 시 네트워크로 408 패킷이 방출되지 않음. |
| CB-SIG-007 | UAS는 상대방이 보낸 INVITE 2xx에 대한 ACK가 새로운 branch를 가지고 유입되어도 다이얼로그 키(Call-ID, From, To)로 매칭하여 처리한다. | RFC 6026 §8.7 | U | 새 branch를 가진 ACK 수신 시 stray로 버려지지 않고 해당 다이얼로그의 Confirmed 상태로 전이됨. |

---

## 3. 100rel & PRACK (접두어: PRK, 근거: RFC 3262)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-PRK-001 | UAS는 발신 INVITE에 `Supported: 100rel` 또는 `Require: 100rel`이 포함된 경우에만 1xx 신뢰성 응답에 `Require: 100rel`을 붙인다. | RFC 3262 §3 | U | 미포함 INVITE 수신 시 183에 `Require: 100rel`이 없어야 함. |
| CB-PRK-002 | UAS가 101~199 범위의 신뢰성 임시 응답을 전송할 때 1 이상의 양의 정수로 시작하는 `RSeq` 헤더를 부여한다. | RFC 3262 §7.1 | U | 생성된 183 응답에 `RSeq: 1` 이상의 정수가 존재함. |
| CB-PRK-003 | UAS는 동일 다이얼로그 내에서 후속 신뢰성 임시 응답을 보낼 때 `RSeq` 값을 1씩 단조 증가시킨다. | RFC 3262 §3 | U | 연속 183 전송 시 RSeq가 1, 2, 3으로 1씩 증가함. |
| CB-PRK-004 | UAS는 신뢰성 임시 응답 전송 후 T1 타이머로 시작하여 두 배씩 증가하는 재전송 타이머를 구동한다. | RFC 3262 §3 | T | 0.5s, 1.5s, 3.5s 시점에 183 재전송 패킷이 방출됨. |
| CB-PRK-005 | UAS는 신뢰성 임시 응답 재전송 간격을 T2(기본 4초)로 제한한다. | RFC 3262 §3 | T | 재전송 간격이 4초를 초과하지 않음. |
| CB-PRK-006 | UAS는 64×T1(32초) 동안 PRACK을 수신하지 못하면 해당 INVITE 트랜잭션에 504 응답을 전송하고 다이얼로그를 종료한다. | RFC 3262 §3 | T | 32초 경과 시 504 응답이 송신되고 다이얼로그가 제거됨. |
| CB-PRK-007 | UAS는 수신된 PRACK의 `RAck` 헤더에 기록된 RSeq, CSeq 번호 및 메서드가 미확인 1xx 응답과 일치하면 즉시 1xx 재전송을 중단한다. | RFC 3262 §3 | U | 정상 PRACK 수신 시 재전송 타이머가 정지되고 활성 타이머가 0이 됨. |
| CB-PRK-008 | UAS는 일치하는 PRACK 요청을 수신하면 200 OK 응답을 반환한다. | RFC 3262 §3 | U | PRACK에 대한 응답 코드가 200이어야 함. |
| CB-PRK-009 | UAS는 일치하는 진행 중인 신뢰성 임시 응답이 없는 PRACK을 수신하면 481 응답으로 거부한다. | RFC 3262 §3 | U | 존재하지 않는 RSeq에 대한 PRACK 수신 시 481 응답 반환. |
| CB-PRK-010 | UAS는 앞서 보낸 신뢰성 임시 응답에 대한 PRACK 200 OK가 완료되기 전에는 후속 신뢰성 임시 응답을 전송하지 않는다. | RFC 3262 §3 | T | 미확인 상태에서 후속 183 호출 시 오류 반환 또는 대기 큐 적재. |
| CB-PRK-011 | UAC로서 동작 시 수신된 1xx에 `Require: 100rel`과 `RSeq`가 있으면 CSeq 번호를 1 증가시킨 PRACK 요청을 생성하여 송신한다. | RFC 3262 §4 | U | 송신된 PRACK의 CSeq 메서드가 PRACK이고 번호가 증가함. |
| CB-PRK-012 | UAC는 송신하는 PRACK의 `RAck` 헤더에 수신된 1xx의 RSeq 값, INVITE의 CSeq 번호, "INVITE" 메서드를 기재한다. | RFC 3262 §7.2 | U | `RAck: 1 314159 INVITE` 형식과 일치함. |

---

## 4. Session Timers (접두어: SST, 근거: RFC 4028)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-SST-001 | UAS는 INVITE에 `Session-Expires` 헤더가 수신되면 이를 파싱하여 세션 만료 시간과 `refresher` 파라미터를 추출한다. | RFC 4028 §7.2 | U | delta-seconds 정수와 "uac" 또는 "uas" 문자열이 올바르게 추출됨. |
| CB-SST-002 | UAS는 수신된 `Session-Expires` 값이 자체 설정된 `Min-SE`보다 작으면 422 Session Interval Too Small 응답과 함께 자체 `Min-SE` 헤더를 반환한다. | RFC 4028 §7.2 | U | 422 상태코드 및 응답에 `Min-SE: <설정값>` 헤더가 포함됨. |
| CB-SST-003 | UAS는 2xx 응답 생성 시 최종 결정된 만료 시간과 `refresher` 값을 `Session-Expires` 헤더에 담아 전송한다. | RFC 4028 §7.2 | U | 200 OK 헤더에 `Session-Expires: 1800;refresher=uac`가 포함됨. |
| CB-SST-004 | 콜봇이 `refresher=uas`로 지정된 경우 세션 만료 시간의 50% 시점에 in-dialog re-INVITE(또는 UPDATE)를 송신한다. | RFC 4028 §10 | T | 만료 1800초 설정 시 900초 시점에 세션 갱신 요청이 전송됨. |
| CB-SST-005 | 콜봇이 `refresher=uac`로 지정된 경우 만료 시간의 100%까지 상대방의 갱신 요청이 없으면 다이얼로그를 정리하고 BYE를 송신한다. | RFC 4028 §11 | T | 1800초 경과 시점에 BYE가 자동 송출되고 내부 호 상태가 제거됨. |
| CB-SST-006 | 세션 갱신 요청에 대한 2xx 응답을 수신하면 만료 타이머를 새로 계산하여 초기화한다. | RFC 4028 §10 | T | 갱신 성공 시 만료 타이머가 새 만료 시각으로 재스케줄링됨. |
| CB-SST-007 | 세션 갱신 요청이 481 Call/Transaction Does Not Exist 응답을 받으면 즉시 다이얼로그를 Terminated 상태로 전환한다. | RFC 4028 §10 | U | 481 수신 즉시 미디어 중단 및 호 종료 콜백 발생. |

---

## 5. 상담사 호 전환 / REFER & Replaces (접두어: XFR, 근거: RFC 3515, RFC 3891)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-XFR-001 | 콜봇은 호 전환 트리거 발생 시 `Refer-To` 헤더에 상담사 SIP URI를 담은 REFER 요청을 전송한다. | RFC 3515 §2.4.2 | U | 송신된 REFER 메시지에 `Refer-To: <sip:...>` 헤더가 올바르게 설정됨. |
| CB-XFR-002 | 콜봇은 Attended Transfer 수행 시 `Refer-To` URI에 인코딩된 `Replaces` 헤더 파라미터를 추가한다. | RFC 3891 §6 | U | `Refer-To: <sip:agent@host?Replaces=callid%3Bto-tag%3D...>` 형식 검증. |
| CB-XFR-003 | 콜봇은 REFER 요청에 대한 202 Accepted 응답을 수신하면 전환 다이얼로그 상태를 `Transferring`으로 변경한다. | RFC 3515 §2.4.3 | T | 202 수신 시 상태 전이 및 전환 진행 타이머 가동. |
| CB-XFR-004 | 콜봇은 전환 진행 중 수신되는 `Event: refer` NOTIFY 메시지에 대해 즉시 200 OK를 응답한다. | RFC 3515 §2.4.4 | U | NOTIFY 수신 시 CSeq를 매칭하여 200 OK를 전송함. |
| CB-XFR-005 | 콜봇은 NOTIFY 본문의 상태 라인이 `SIP/2.0 200 OK`인 최종 성공 통보를 받으면 기존 통화에 대해 BYE를 전송한다. | RFC 3515 §2.4.4 | L | 성공 NOTIFY 수신 후 봇 다이얼로그에서 BYE가 송출됨. |
| CB-XFR-006 | 콜봇은 NOTIFY 본문이 4xx~6xx 실패로 통보되면 전환 실패 이벤트를 AI 엔진에 알리고 기존 호를 유지한다. | RFC 3515 §2.4.4 | L | 실패 NOTIFY 수신 후 기존 통화 세션이 종료되지 않고 유지됨. |
| CB-XFR-007 | 인바운드로 REFER 요청을 수신했을 때 설정상 호 전환을 허용하지 않는 경우 403 Forbidden으로 거부한다. | RFC 3515 §2.4.2 | U | 인바운드 REFER 수신 시 정책 검사 후 403 반환. |

---

## 6. SIP UPDATE 메서드 (접두어: UPD, 근거: RFC 3311)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-UPD-001 | UAS는 다이얼로그가 아직 완전히 수립되기 전(Early Dialog 상태)에 수신된 UPDATE 요청을 수용한다. | RFC 3311 §5.2 | U | 183 이후 final 응답 전 유입된 UPDATE에 대해 거절하지 않고 처리함. |
| CB-UPD-002 | UAS는 UPDATE 요청에 새로운 SDP 오퍼가 포함된 경우 이를 평가하여 200 OK 본문에 Answer SDP를 포함하여 응답한다. | RFC 3311 §5.2 | U | UPDATE 200 OK 응답의 Content-Type이 application/sdp이고 Answer가 존재함. |
| CB-UPD-003 | UAS는 이전 Offer/Answer 교환이 아직 완료되지 않은 상태에서 UPDATE 수신 시 491 Request Pending 응답을 반환한다. | RFC 3311 §5.2 | T | 진행 중인 OAN이 있을 때 수신된 UPDATE에 491 코드가 반환됨. |
| CB-UPD-004 | 콜봇은 다이얼로그 상태(Early 또는 Confirmed)를 변경하지 않고 미디어 코덱이나 세션 타이머만 갱신할 때 UPDATE를 송신한다. | RFC 3311 §5.1 | U | 송신된 UPDATE의 CSeq 메서드가 UPDATE이고 다이얼로그 상태가 유지됨. |

---

## 7. SDP 구문 및 필드 순서 (접두어: SDP, 근거: RFC 8866, RFC 4566)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-SDP-001 | SDP 생성기는 `v=, o=, s=, c=, t=, m=, a=`의 엄격한 라인 순서를 준수하여 출력한다. | RFC 8866 §5 | U | 생성된 SDP 텍스트에서 라인 순서가 어긋나지 않음. |
| CB-SDP-002 | SDP 파서는 라인 순서가 RFC 8866 명세를 위반한 SDP를 수신했을 때 구문 오류(Syntax Error)를 반환한다. | RFC 8866 §5 | U | `t=` 라인이 `c=` 라인보다 앞에 나오는 등 순서 위반 시 파싱 에러 발생. |
| CB-SDP-003 | SDP 파서는 `m=audio <port> RTP/AVP <pt...>` 라인에서 포트 번호, 전송 프로토콜, 페이로드 리스트를 분리 추출한다. | RFC 8866 §5.14 | U | 미디어 타입 audio, 정수 포트, 포맷 목록이 슬라이스로 파싱됨. |
| CB-SDP-004 | SDP 파서는 `a=rtpmap:<pt> <encoding>/<clock>[/<channels>]` 속성을 읽어 코덱 이름과 샘플링 레이트를 등록한다. | RFC 8866 §6.6 | U | `a=rtpmap:0 PCMU/8000`에서 PT 0, 이름 PCMU, 레이트 8000 추출 성공. |

---

## 8. SDP Offer/Answer 및 미디어 제어 (접두어: OAN, 근거: RFC 3264)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-OAN-001 | UAS는 INVITE의 SDP 오퍼에서 지원하지 않는 코덱만 나열된 경우 488 Not Acceptable Here를 반환한다. | RFC 3264 §6.1 | U | 지원 외 코덱 오퍼 수신 시 488 응답 반환. |
| CB-OAN-002 | UAS는 오퍼에 공통 지원 코덱이 있는 경우 일치하는 코덱만 선별하여 Answer SDP를 생성한다. | RFC 3264 §6.1 | U | Answer SDP의 `m=audio` 페이로드 리스트에 교집합 코덱만 남음. |
| CB-OAN-003 | Early Media 송출 시 183 Session Progress 응답에 봇의 Answer SDP를 포함한다. | RFC 3264 §5 | U | 183 메시지의 Content-Type이 application/sdp이고 Body에 Answer SDP가 존재함. |
| CB-OAN-004 | 183 응답에 이미 Answer SDP가 전달된 경우 최종 200 OK 응답의 SDP는 183의 SDP와 버전 및 미디어 파라미터가 동일해야 한다. | RFC 3264 §5 | U | 183의 SDP와 200 OK의 SDP 내용이 동일함. |
| CB-OAN-005 | AI 봇이 백그라운드 대기 상태로 전환할 때 `a=sendonly` 속성을 가진 re-INVITE(또는 200 OK Answer)를 전송한다. | RFC 3264 §8.4 | U | SDP 본문에 `a=sendonly` 라인이 설정됨. |
| CB-OAN-006 | 통화 보류(Hold) 수신 시 상대방이 `c=0.0.0.0` 또는 `a=sendonly`를 보냈을 경우 봇은 `a=recvonly`로 응답하고 음성 송출을 멈춘다. | RFC 3264 §8.4 | U | 응답 SDP에 `a=recvonly`가 명시되고 오디오 송신 타이머가 일시정지됨. |

---

## 9. 실시간 음성 스트리밍 & RTCP (접두어: RTP, RTC, 근거: RFC 3550, RFC 3551)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-RTP-001 | RTP 송신기는 20ms 간격으로 정확히 160바이트의 G.711(PCMU/PCMA) 오디오 데이터를 페이로드로 패킷화하여 전송한다. | RFC 3551 §4.5 | B | 송신 패킷 간격 평균이 20ms ± 2ms이고 페이로드 크기가 160바이트임. |
| CB-RTP-002 | RTP 송신기는 패킷을 전송할 때마다 Sequence Number를 1씩 단조 증가시킨다. | RFC 3550 §5.1 | U | 연속 100개 패킷의 시퀀스 번호 차이가 항상 1임. |
| CB-RTP-003 | RTP 송신기는 20ms 프레임마다 타임스탬프를 160(8kHz 기준)씩 증가시킨다. | RFC 3550 §5.1 | U | 타임스탬프 증가량이 160 단위로 일정함. |
| CB-RTP-004 | RTP 세션 초기화 시 무작위 32비트 SSRC 식별자를 생성하여 모든 송신 패킷 헤더에 기록한다. | RFC 3550 §5.1 | U | SSRC가 0이 아닌 무작위 값이며 동일 세션 동안 변경되지 않음. |
| CB-RTP-005 | RTP 수신기는 수신된 패킷의 시퀀스 번호와 타임스탬프를 대조하여 지터 버퍼에 순서대로 정렬 삽입한다. | RFC 3550 §5.1 | U | 순서가 뒤바뀐 패킷 2개가 수신되어도 버퍼에서 올바른 순서로 정렬됨. |
| CB-RTP-006 | 오디오 출력(TTS) 시작 시 첫 번째 패킷 헤더의 Marker(M) 비트를 1로 설정하여 오디오 토크스퍼트(Talkspurt)의 시작을 알린다. | RFC 3551 §4.5 | U | 무음 후 첫 번째 송신 패킷의 M 비트가 1이고 이후 패킷은 0임. |
| CB-RTC-001 | RTCP 수신 모듈은 상대방이 보낸 Sender Report(SR) 패킷의 NTP 타임스탬프와 RTP 타임스탬프를 파싱하여 기록한다. | RFC 3550 §6.4.1 | U | 수신된 SR의 NTP 타임스탬프 값이 통계 컨텍스트에 저장됨. |
| CB-RTC-002 | RTCP 송신기는 주기적으로(기본 5초) 수신 패킷 손실률(fraction lost)과 누적 지터(interarrival jitter)를 계산하여 Receiver Report(RR)를 송신한다. | RFC 3550 §6.4.2 | T | 5초 주기로 RTCP RR 패킷이 상대방 미디어 RTCP 포트로 전송됨. |

---

## 10. DTMF 텔레포니 이벤트 (접두어: DTM, 근거: RFC 4733)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-DTM-001 | SDP 파서는 `telephone-event/8000`에 매핑된 dynamic payload type 번호를 추출하여 DTMF 페이로드 번호로 등록한다. | RFC 4733 §2.1 | U | `a=rtpmap:101 telephone-event/8000`에서 101이 DTMF PT로 인식됨. |
| CB-DTM-002 | RTP 수신기는 등록된 DTMF 페이로드 번호를 가진 패킷 수신 시 이를 오디오 디코더로 보내지 않고 DTMF 이벤트 파서로 전달한다. | RFC 4733 §2.3 | U | DTMF 패킷 수신 시 오디오 버퍼가 아닌 DTMF 이벤트 큐에 인입됨. |
| CB-DTM-003 | DTMF 파서는 페이로드 첫 바이트의 Event 필드를 읽어 키패드 숫자('0'~'9', '*', '#')로 디코딩한다. | RFC 4733 §3.2 | U | Event ID 0은 '0', 9는 '9', 10은 '*', 11은 '#'으로 변환됨. |
| CB-DTM-004 | DTMF 파서는 End of Event(E) 플래그가 1로 설정된 패킷을 수신했을 때만 완성된 단일 키패드 입력 이벤트로 확정하여 콜백을 호출한다. | RFC 4733 §2.5.2 | U | 동일 이벤트의 진행 패킷(E=0)은 무시하고 E=1 패킷에서 1회만 `OnDTMF` 호출. |
| CB-DTM-005 | 네트워크 중복으로 인해 동일한 E=1 패킷이 재전송되더라도 타임스탬프가 동일하면 중복 입력을 무시한다. | RFC 4733 §2.5.2 | U | 동일 타임스탬프의 E=1 패킷 3회 연속 수신 시 콜백은 1회만 발생. |
| CB-DTM-006 | 콜봇이 아웃바운드로 DTMF 톤을 전송할 때 50ms 이상의 듀레이션을 가지며 최소 3회 이상의 연속 패킷을 송출한다. | RFC 4733 §2.5.1 | U | 송출된 DTMF 패킷 수가 3개 이상이고 마지막 패킷의 E 플래그가 1임. |

---

## 11. Opus 고음질 오디오 코덱 (접두어: COD, 근거: RFC 7587)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-COD-001 | SDP 파서는 `a=rtpmap:<pt> opus/48000/2` 속성을 읽어 Opus 코덱을 식별하고 클럭 레이트를 48000Hz로 설정한다. | RFC 7587 §6.1 | U | Opus 오퍼 수신 시 샘플링 레이트가 48000Hz로 등록됨. |
| CB-COD-002 | SDP 파서는 `a=fmtp:<pt>`에서 `maxaveragebitrate`, `useinbandfec` 파라미터를 파싱하여 오디오 설정에 반영한다. | RFC 7587 §6.1 | U | `useinbandfec=1` 수신 시 패킷 인밴드 FEC 수용 플래그가 활성화됨. |
| CB-COD-003 | 콜봇이 고음질 모드로 Answer 생성 시 기본 ptime을 20ms로 지정하여 SDP에 포함한다. | RFC 7587 §6.1 | U | Answer SDP에 `a=ptime:20` 속성이 포함됨. |

---

## 12. 발신번호 인증 및 PAI / Privacy (접두어: PAI, 근거: RFC 3323, RFC 3325)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-PAI-001 | UAS는 인바운드 INVITE에서 `P-Asserted-Identity` 헤더를 추출하여 전화번호 또는 SIP URI를 파싱한다. | RFC 3325 §9.1 | U | `P-Asserted-Identity: <tel:+821012345678>`에서 `+821012345678`이 추출됨. |
| CB-PAI-002 | INVITE의 From 헤더가 anonymous이더라도 PAI 헤더가 존재하면 호 컨텍스트의 실발신자 번호를 PAI 값으로 지정한다. | RFC 3325 §9.1 | U | `Call.CallerID`가 PAI 번호와 일치함. |
| CB-PAI-003 | 신뢰할 수 없는 프록시/소스 주소에서 수신된 요청의 PAI 헤더는 파싱하지 않고 무시한다. | RFC 3325 §5 | U | 비인가 IP에서 온 PAI는 폐기되고 From 번호가 사용됨. |
| CB-PAI-004 | 아웃바운드 봇 발신 시 설정된 대표 발신번호를 `P-Asserted-Identity` 헤더에 추가하여 송신한다. | RFC 3325 §9.2 | U | 아웃바운드 INVITE 메시지에 PAI 헤더가 포함됨. |
| CB-PAI-005 | 발신자 번호 표시 제한 설정 시 `Privacy: id` 헤더를 추가하고 From을 익명 URI로 구성한다. | RFC 3323 §4.1 | U | From 헤더가 `anonymous@anonymous.invalid`이고 `Privacy: id`가 존재함. |

---

## 13. DNS SRV/NAPTR 서버 탐색 및 장애 대응 (접두어: RSV, 근거: RFC 3263)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-RSV-001 | 리졸버는 SIP URI의 도메인에 포트가 명시되지 않은 경우 `_sip._udp.<domain>` SRV 레코드 조회를 우선 수행한다. | RFC 3263 §4.2 | U | 호스트만 있는 URI 해석 시 DNS SRV 쿼리가 발행됨. |
| CB-RSV-002 | 리졸버는 반환된 SRV 레코드 목록 중 Priority가 가장 낮은(우선순위가 높은) 타깃 서버를 1차 목적지로 선택한다. | RFC 3263 §4.2 | U | Priority 10과 20 중 10 타깃이 선택됨. |
| CB-RSV-003 | 1차 타깃 서버로 전송한 INVITE가 트랜잭션 타임아웃(Timer B)되면 즉시 다음 우선순위 SRV 타깃으로 페일오버하여 재전송한다. | RFC 3263 §4.3 | T | 1차 장애 시 2차 타깃 IP로 새 클라이언트 트랜잭션이 발송됨. |
| CB-RSV-004 | 동일 Priority를 가진 여러 타깃이 있을 경우 Weight(가중치) 비율에 비례하여 트래픽을 분산 선택한다. | RFC 3263 §4.2 | B | 100회 요청 시 가중치 비율대로 목적지 분산 통계 확인. |

---

## 14. SRTP 보안 음성 전송 (접두어: SRT, 근거: RFC 3711, RFC 4568)

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
|---|---|---|:---:|---|
| CB-SRT-001 | SDP 파서는 `a=crypto:<tag> <suite> inline:<key_params>` 속성을 읽어 SRTP 마스터 키와 암호화 스위트를 추출한다. | RFC 4568 §5.1 | U | `AES_CM_128_HMAC_SHA1_80` 스위트 및 마스터 키 Base64 디코딩 성공. |
| CB-SRT-002 | SRTP 암호화 송신기는 일반 RTP 페이로드를 AES-CM 알고리즘으로 암호화하고 끝에 HMAC 인증 태그를 첨부하여 전송한다. | RFC 3711 §3.1 | U | 송신 패킷 페이로드가 암호화되고 헤더 인증 태그 길이가 스위트 규격과 일치함. |
| CB-SRT-003 | SRTP 복호화 수신기는 HMAC 인증 태그 검증에 실패한 패킷을 즉시 폐기하고 지터 버퍼에 넣지 않는다. | RFC 3711 §3.3 | U | 위조된 인증 태그 패킷 수신 시 오류 카운터 증가 및 패킷 폐기. |
| CB-SRT-004 | SRTP 수신기는 32비트 롤오버 카운터(ROC)를 유지하여 시퀀스 번호가 65535를 넘어도 올바른 인덱스로 복호화한다. | RFC 3711 §3.3.1 | U | 시퀀스 번호 65535 롤오버 전후 패킷이 모두 정상 복호화됨. |

---

## 15. 16개 RFC 전수 대조 및 검증 매트릭스

사용자 요청에 명시된 16개 RFC가 본 명세서에 단 하나도 빠짐없이 반영되었음을 검증한 매트릭스입니다.

| 순번 | IETF RFC | 표준 명칭 | 요구사항 접두어 | 명세 항목 ID | 반영 여부 |
|:---:|---|---|:---:|---|:---:|
| 1 | **RFC 3261** | SIP Core | `SIG` | CB-SIG-001, CB-SIG-004 | **완료 (100%)** |
| 2 | **RFC 6026** | Corrections for INVITE | `SIG` | CB-SIG-004, CB-SIG-007 | **완료 (100%)** |
| 3 | **RFC 4320** | Corrections for Non-INVITE | `SIG` | CB-SIG-005, CB-SIG-006 | **완료 (100%)** |
| 4 | **RFC 3581** | Symmetric Response Routing (`rport`) | `SIG` | CB-SIG-002, CB-SIG-003 | **완료 (100%)** |
| 5 | **RFC 4028** | Session Timers in SIP | `SST` | CB-SST-001 ~ CB-SST-007 | **완료 (100%)** |
| 6 | **RFC 3262** | 100rel & PRACK | `PRK` | CB-PRK-001 ~ CB-PRK-012 | **완료 (100%)** |
| 7 | **RFC 3515** | SIP REFER Method | `XFR` | CB-XFR-001 ~ CB-XFR-007 | **완료 (100%)** |
| 8 | **RFC 3891** | The "Replaces" Header | `XFR` | CB-XFR-002 | **완료 (100%)** |
| 9 | **RFC 3311** | SIP UPDATE Method | `UPD` | CB-UPD-001 ~ CB-UPD-004 | **완료 (100%)** |
| 10 | **RFC 4566 / 8866** | SDP (Session Description Protocol) | `SDP` | CB-SDP-001 ~ CB-SDP-004 | **완료 (100%)** |
| 11 | **RFC 3264** | An Offer/Answer Model with SDP | `OAN` | CB-OAN-001 ~ CB-OAN-006 | **완료 (100%)** |
| 12 | **RFC 3550 / 3551** | RTP / RTCP Protocol | `RTP`, `RTC` | CB-RTP-001 ~ 006, CB-RTC-001 ~ 002 | **완료 (100%)** |
| 13 | **RFC 4733** | RTP Payload for DTMF Digits | `DTM` | CB-DTM-001 ~ CB-DTM-006 | **완료 (100%)** |
| 14 | **RFC 7587** | RTP Payload Format for Opus | `COD` | CB-COD-001 ~ CB-COD-003 | **완료 (100%)** |
| 15 | **RFC 3323 / 3325** | Privacy & P-Asserted-Identity | `PAI` | CB-PAI-001 ~ CB-PAI-005 | **완료 (100%)** |
| 16 | **RFC 3263** | Locating SIP Servers (DNS SRV) | `RSV` | CB-RSV-001 ~ CB-RSV-004 | **완료 (100%)** |
| 17 | **RFC 3711** | Secure RTP (SRTP) | `SRT` | CB-SRT-001 ~ CB-SRT-004 | **완료 (100%)** |

---

## 16. 저장소 요구사항과의 대응 (2026-12-02)

`docs/requirements/`의 ID가 기준이다. "흡수"는 같은 내용이 저장소 ID로 이미 있다는 뜻이고, "정정"은 이 문서의 내용이 RFC나 결정과 달라 저장소 쪽 내용을 따른다는 뜻이다.

| 이 문서 | 저장소 ID | 처리 |
| --- | --- | --- |
| CB-SIG-001~007 | IST, NIST, TPT(rport, received), UAS-004, MAT | 흡수 (M1·M2 구현) |
| CB-PRK-001~004, 006~012 | PRK-001~013 | 흡수 (M3) |
| CB-PRK-005 | PRK-004 | **정정.** RFC 3262 §3은 신뢰성 1xx 재전송을 T1부터 두 배씩 늘리고 T2로 묶지 않는다. 64×T1까지 계속한다 |
| CB-PRK-006 | PRK-003 | 흡수. 시간 초과 응답은 5xx(구현 504) |
| CB-SST-001~004, 006, 007 | SST-001~016 | 흡수 (M3) |
| CB-SST-005 | SST | **정정.** RFC 4028 §10은 만료 시각 전(min(32초, 간격/3) 전)에 BYE를 보낸다. 100 %가 아니다 |
| CB-XFR-001, 003~007 | RFR-001~015 | 흡수 (M4 S2) |
| CB-XFR-002 | RFR-016 | 흡수 (M4 S4) |
| CB-UPD-001~004 | UPD-001~014 | 흡수 (M3, early UPDATE는 UPD-013·014) |
| CB-SDP-001, 003, 004 | SDP-001~018 | 흡수 (M3) |
| CB-SDP-002 | SDP-004, SDP-019 | **정정(D-25).** 순서가 틀린 SDP는 받아들이고 센다. 엄격 모드에서만 거부한다 |
| CB-OAN-001~006 | OAN-001~014 | 흡수 (M3). CB-OAN-005의 봇 대기 sendonly는 앱이 `Session` 방향으로 한다 |
| CB-RTP-001~006, CB-RTC-001~002 | RTP, JIT, RTC, REL | 흡수 (M3) |
| CB-DTM-001~006 | DTM-001~009 | 흡수. **정정:** fmtp는 `0-16`이 아니라 `0-15`다(16 flash는 처리하지 않는다, 검수 F10) |
| CB-COD-001~003 (Opus) | — | 범위 밖. 연동 대상이 Opus를 요구할 때 판단(RFC 점검 G8) |
| CB-PAI-001~005 | PAI-001~007 | 흡수 (M4 S1) |
| CB-RSV-001~004 | RSV-005~010 | 흡수 (M4 S2). CB-RSV-001은 NAPTR을 먼저 묻는 RFC 3263 §4.1 순서로 정정 |
| CB-SRT-001~004 | — | M5 (TLS 묶음과 함께) |

