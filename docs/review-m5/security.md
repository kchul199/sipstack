판정: 조건부 승인 — 암호 원시 연산(RFC 3711 KDF·AES-CM·HMAC, STUN MESSAGE-INTEGRITY, TLS 이름 확인, AES-GCM 토큰)은 맞지만, SRTP 컨텍스트 수명 관리 두 건(위조 패킷의 SSRC 표 고갈, 재키 때 송신 인덱스 재사용)과 proxy SBC 입장 우회 한 건(P1 3건)을 고쳐야 게이트를 통과한다.

검수 방법: 저장소를 `/tmp/rv-sec`로 복사해 `git diff 7640c58 HEAD` 범위만 봤다. `docs/m5-plan.md`, `docs/requirements/m5.md`, `docs/decisions.md`(D-39~D-46), `CLAUDE.md`를 먼저 읽었다. 그다음 srtp/, sdp/crypto.go, stun/, media/ice.go·srtp.go·relay.go, internal/certs, transport/tls.go·tcp.go·ws.go, internal/wsframe, sbc/(engine, headers, numbers, hide), proxy/sbc.go·route.go, obs/adminapi.go·mask.go·dump.go, internal/adminapi, cdr/writer.go, cmd/vbgw/register.go, ua/register.go, ua/info.go, b2b/info.go·admin.go·ice.go, mediasrv의 digit_in·applySRTP·applyICE, mctl/ops.go를 한 줄씩 읽었다. 의심 가는 곳마다 복사본에 공격·재현 시험을 짜서 돌렸고(srtp: 위조 SSRC 16개로 표 채우기, 같은 키 두 컨텍스트의 SRTCP 키스트림 비교 / media: 상대 키만 바뀐 SetSRTP / proxy: 트렁크 밖 출발지의 To-tag INVITE·MESSAGE·REGISTER / obs: 틀린 토큰 1000회), 끝난 뒤 지웠다. `go test -race`를 관련 패키지 15개에 돌려 모두 통과했다. 퍼저 4개(FuzzSRTPUnprotect, FuzzSTUN, FuzzWSServerRead, FuzzSBCRules)는 각각 25초씩 돌렸고 충돌이 없었다. RFC 3711 B.2·B.3, RFC 5769 시험 벡터가 있는지도 확인했다. 원 저장소는 바꾸지 않았다.

## 발견 사항

| ID | 심각도 | 파일:줄 | 내용 | 실패 시나리오 | 제안 |
| --- | --- | --- | --- | --- | --- |
| S1 | P1 | srtp/srtp.go:232-242, srtp/packet.go:141, 202 | `UnprotectRTP`·`UnprotectRTCP`가 인증 태그를 보기 **전에** `c.stream(ssrc)`로 SSRC 항목을 만든다. 표 상한(MaxStreams=16)이 다 차면 그 뒤로 새 SSRC는 영구히 `ErrTooManySSRC`가 된다. SRT-006("인증 실패 패킷은 상태를 바꾸지 않는다")을 어긴다. | 상대 주소를 위조한 UDP 패킷 16개(SSRC 0x1000~0x100F, 태그는 아무 값)를 보내면 모두 `ErrAuth`로 버려지지만 표는 찬다. 그 뒤 정상 송신자의 첫 패킷(SSRC 0xdecafbad)은 `srtp: too many SSRCs`로 거부되고, 호는 끝까지 한쪽 소리가 없다. 통화 중 상대가 SSRC를 바꿀 때(브리지, 전환)도 같은 결과다. **재현함**(srtp 단위 시험, streams=16 뒤 정상 패킷 거부). 기본 latch(Drop)에서는 공격자가 상대 IP:port를 위조해야 하지만, UDP 출발지 위조는 BCP38이 없는 경로에서 오프패스로도 된다. | 받는 쪽은 `c.streams`를 읽기만 하고, 없으면 임시 `stream{}`(ROC 0, init false)로 인덱스를 추정해 인증한다. 인증과 재생 검사를 통과한 뒤에만 표에 넣는다. 표가 찼으면 가장 오래 조용한 SSRC를 내보내는 방식도 검토한다. 회귀 시험: 위조 SSRC 16개 뒤 정상 SSRC 통과. |
| S2 | P1 | media/srtp.go:52-71(`equal`, `SetSRTP`), b2b/b2b.go:216-229(레그 키는 호 동안 고정) | `SetSRTP`는 Tx와 Rx를 묶어서 비교한다. 상대만 새 키를 보내면(re-INVITE/UPDATE, RFC 4568 §7.1.4) **우리 Tx 키는 그대로인데** `txRTP`·`txRTCP` 컨텍스트를 새로 만든다. 그러면 ROC, SRTCP 인덱스(`rtcpNext`)와 송신 상태가 0으로 돌아가고, 같은 마스터 키와 같은 SSRC로 이미 쓴 인덱스를 다시 쓴다(RFC 3711 §9.1 위반, 키스트림 재사용). | ① SRTCP: 재키 직후 첫 SRTCP가 인덱스 0으로 다시 나간다. 같은 키의 두 컨텍스트에서 `c1⊕c2 == p1⊕p2`가 성립하는 것을 **재현함**(srtp 시험). media에서 Rx만 바뀐 `SetSRTP`가 txRTP·txRTCP를 모두 갈아 끼우는 것도 **재현함**. 상대의 재생 창은 그대로라서 우리 SRTCP가 재생 공격으로 거부되고 RTCP 통계도 끊긴다. ② SRTP: 통화가 65 536 패킷(50 pps에서 약 22분)을 넘긴 뒤 상대가 재키하면, 우리는 ROC=0으로 다시 암호화한다. 이전 ROC 0 구간과 (SSRC, 인덱스)가 겹쳐 키스트림이 재사용되고, 상대는 ROC 1을 기대하므로 인증 실패로 단방향 무음이 된다(코드 분석. 22분 경계는 시험으로 만들지 않음). | 방향별로 따로 비교해 Tx 키가 같으면 txRTP·txRTCP 컨텍스트를 그대로 넘기고, Rx 컨텍스트만 새로 만든다. 또는 상대가 키를 바꾸는 offer/answer에는 우리 쪽도 `capsA.SRTPKey`를 새로 만든다(SRT-015·016 취지). 회귀 시험: Rx만 바뀐 SetSRTP 뒤 송신 ROC와 SRTCP 인덱스가 이어지는지 본다. |
| S3 | P1 | proxy/sbc.go:31-35 | proxy SBC는 **To-tag 없는 INVITE만** 입장 검사(트렁크 매핑, no_trunk 403, 차단 목록, max_calls, CPS)를 한다. INVITE에 To-tag를 붙이면 "대화 안 요청"으로 취급되어 검사를 건너뛴다. MESSAGE, REGISTER, SUBSCRIBE, OPTIONS 같은 대화 밖 비-INVITE도 트렁크가 없어도 그대로 전달된다. proxy는 대화 상태가 없어서 To-tag가 진짜인지 모르고, `admit`의 relay 검사도 To-tag가 있으면 면제한다. | 규칙이 `up: 10.0.0.0/24` 하나뿐인 proxy에 192.0.2.66이 `To: …;tag=forged`인 INVITE, MESSAGE, REGISTER를 보낸다. 세 요청 모두 응답 없이 안쪽 10.0.1.2로 전달된다(403 기대). **재현함**(proxy 단위 시험). 결과: 트렁크 차단 목록, CPS, max_calls를 모두 우회해 안쪽 장비로 요청을 무제한 흘려보낼 수 있다(SBC-001 "들어온 요청" 위반). | 트렁크에 맞지 않는 출발지(`Default` 없음)는 메서드와 상관없이 403으로 거부한다. To-tag가 있는 요청은 우리 Record-Route(hide 모드면 열리는 `ht` 토큰)가 Route 맨 위에 있을 때만 대화 안 요청으로 인정한다. 비-INVITE에도 트렁크 CPS 버킷을 적용할지 결정해 `decisions.md`에 적는다. |
| S4 | P2 | media/relay.go:205-215, srtp/packet.go:104-128 | 브리지 relay는 우리 SSRC를 쓰고 seq를 "원천 seq + 고정 오프셋"으로 만든다(중복·역순을 그대로 보존). `ProtectRTP`는 송신 인덱스가 단조 증가하는지 확인하지 않는다. 그래서 반대 레그 상대가 고른 seq 때문에 같은 키, 같은 SSRC, 같은 인덱스로 서로 다른 평문을 암호화할 수 있다. | 평문 RTP 레그(SBC-022로 평문↔SRTP 브리지를 허용한 경우)의 상대가 seq를 128 이상 되돌리거나 중복 seq를 보낸다. 그러면 SRTP 레그로 나가는 패킷이 이전 인덱스를 다시 쓴다. B 레그를 도청하는 공범이 있으면 키스트림을 얻어 브리지 전에 우리가 B로 보낸 음성(봇·안내)을 복호할 수 있다. 코드 분석으로 확인했다(같은 seq 두 번 Protect하면 같은 키스트림이 나오는 것은 S2 시험과 같은 원리). | 송신 컨텍스트에 "보낸 최고 인덱스"를 두고, 그 이하 인덱스는 `ErrReplay`로 버린다(송신 측에서는 재정렬이 거의 없다). 또는 relay가 seq를 자체 증가 카운터로 다시 매긴다. |
| S5 | P2 | obs/adminapi.go:91-101 | 출발지별 속도 제한(ADM-009)을 토큰 검사 **뒤에** 적용한다. 틀린 토큰은 제한 없이 시도할 수 있고, 시도마다 감사 로그가 한 줄씩 남는다. | 한 출발지에서 틀린 토큰으로 1초 안에 1000회 요청하면 1000회 모두 401이고(429 없음), 감사 로그도 1000줄 남는다. **재현함**. 토큰이 약하면 온라인 대입 공격이 되고, 강해도 로그로 디스크를 채울 수 있다. | 속도 제한을 토큰 검사 앞으로 옮긴다. 그때는 `rateLimit.by`에 절대 상한을 둔다(지금은 1분 넘게 조용한 항목만 지우므로, 인증 전에 두면 출발지 위조 없이도 TCP 출발지 수만큼 커진다). 401 감사 로그도 출발지별로 줄인다. |
| S6 | P2 | sbc/hide.go:116-122(`Seal`, AAD 없음), proxy/route.go `preprocess` | 토폴로지 토큰에 대화 정보(Call-ID, from-tag)나 만료가 묶여 있지 않다. 한 통화에서 받은 `ht` 토큰을 다른 Call-ID의 요청에 붙여도 열리고, 키를 바꾸기 전까지 영구히 쓸 수 있다. | 바깥 쪽 상대가 정상 통화에서 받은 Record-Route의 `ht=…`를 `Route:`에 넣고, To-tag 붙은 임의 요청을 보낸다. proxy는 토큰을 열어 안쪽 경로를 되살리고 그 경로로 전달한다(S3와 합치면 입장 검사 없이 안쪽 프록시에 닿는다). 코드 분석으로 확인했다. | `Seal`·`Open`의 AAD에 Call-ID(와 방향)를 넣고, 평문에 발급 시각을 넣어 최대 수명(예: 24시간, 세션 타이머보다 길게)을 둔다. |
| S7 | P2 | media/ice.go:96-108 | 인증되지 않은 Binding 요청(USERNAME 없음, 틀린 ufrag나 MI)에도 400·401과 FINGERPRINT를 붙인 응답을 출발지로 돌려보낸다. 속도 제한이 없고 응답이 요청보다 크다. | 20바이트짜리 헤더만 있는 Binding 요청을 피해자 주소로 위조해 미디어 포트에 보내면 48바이트 400 응답이 피해자에게 간다(약 2.4배 반사·증폭). 열린 미디어 포트 수만큼 반사기가 생긴다. 코드 분석과 크기 계산으로 확인했다. | 인증 실패 응답은 세션당 속도를 제한한다(예: 초당 5건). 또는 USERNAME이 없거나 ufrag가 틀리면 조용히 버린다. RFC 8445는 lite 에이전트가 응답하지 않는 처리를 허용한다. |
| S8 | P2 | mctl/ops.go:54-82, cmd/vbgw-media/main.go:131-142 | M5부터 mctl `start`·`update`에 SRTP 마스터 키와 ICE 비밀번호가 실린다. 그런데 mctl은 루프백이 아니어도 평문 TCP에 공유 토큰만 둔다(MCT-013). 로그와 덤프에서는 가리지만 전송 중에는 보호되지 않는다. | vbgw와 vbgw-media를 다른 호스트에 두는 배치(D-24)에서 같은 망의 도청자가 mctl 트래픽에서 `"tx":"…","rx":"…"`를 읽으면, 그 호의 SRTP를 전부 복호할 수 있다. 설계 분석. | 비루프백 mctl에는 TLS를 요구하거나(internal/certs 재사용), 최소한 SRTP를 켰을 때 비루프백 mctl이면 시작 경고를 내고 운영 문서에 명시한다. M6 백로그로 미룰 수 있다. |
| S9 | P2 | cmd/vbgw/main.go:117, 159; cdr/writer.go:385 | `-cdr-hook`의 스킴을 검사하지 않는다. `http://` URL에도 `VBGW_CDR_TOKEN`을 Bearer로 보낸다. URL 자체(쿼리의 토큰, userinfo)는 `/config`에서 가려지지 않는다(`MaskConfig`는 이름에 token·key·pass·secret이 들어간 플래그만 가린다). 잘못된 스킴(`ftp://`)도 시작 때 거부하지 않는다(설정 원칙 "잘못된 값이면 종료 코드 2"). | `-cdr-hook http://collector/x`와 토큰을 함께 주면 토큰과 CDR(`-cdr-raw-numbers`면 원문 번호까지)이 평문으로 나간다. `-cdr-hook https://u:p@h/?token=…`이면 `GET /config`에 그대로 보인다. 코드 분석. | 시작 때 URL을 파싱해 http·https만 받는다. 토큰이 있는데 http이고 루프백이 아니면 종료 코드 2로 끝낸다(또는 명시 플래그를 요구한다). `/config`에서는 URL의 userinfo와 쿼리를 가린다. |
| S10 | P2 | internal/adminapi/adminapi.go:42 | 관리 API의 TLS 설정은 MinVersion만 1.2로 두고 암호 스위트를 제한하지 않는다. Go 1.24 기본값에는 TLS 1.2 ECDHE-CBC-SHA 스위트가 남아 있어 TLS-009와 RFC 9325 §4.2 기준과 다르다. | CBC 스위트만 제안하는 클라이언트와도 관리 API 핸드셰이크가 성립한다. 코드 분석. | `certs.Base()`를 바탕으로 만든다(같은 버전·스위트 정책). |

## 암호 코드 집중 점검

**srtp/ (RFC 3711)**
- 키 유도: `prf`의 IV 구성(마스터 솔트 14바이트를 앞에 두고, 레이블을 바이트 7에 XOR하고, 카운터를 바이트 14~15에 둠)이 §4.3.1·§4.3.3(kdr=0)과 맞다. SRTP는 레이블 0~2, SRTCP는 3~5다. B.3 벡터 시험이 있고 통과한다.
- AES-CM: IV = k_s·2^16 ⊕ SSRC·2^64 ⊕ i·2^16을 바이트 4~7(SSRC), 8~13(48비트 인덱스)으로 구현했다. B.2 벡터 시험이 통과한다. 키스트림 블록 카운터는 16비트라서 패킷당 1 MiB까지 문제가 없다.
- 인증: 태그는 HMAC-SHA1(헤더‖암호문‖ROC)이고 길이는 _80이 10바이트, _32가 4바이트다. SRTCP는 E‖index까지 포함해 항상 80비트다. 비교는 `subtle.ConstantTimeCompare`를 쓴다. 받는 순서는 인덱스 추정 → 재생 검사 → 태그 → 키 사용량 → 복호 → 창·ROC 갱신 순이다. 태그가 실패하면 ROC와 창은 바뀌지 않는다(시험 있음). 다만 SSRC 표가 바뀐다(S1).
- 재생 창: 128비트 창의 `shift`와 `mark`를 n<64, 64≤n<128, n≥128 경계에서 손으로 검증했다. 창보다 오래된 패킷과 중복은 거부한다. SRTCP 창은 태그 확인 뒤에 검사한다.
- ROC 추정: 부록 A와 같다(ROC 0에서 v=ROC−1이 0xFFFFFFFF로 넘어가는 것도 RFC와 같은 동작이며, 인증에서 걸러진다).
- 키 한도: 2^48과 2^31을 송신은 사용 전에, 수신은 인증 뒤에 센다. 90 % 경고는 한 번만 낸다. D-46에 따라 재협상은 M6이다.
- 송신 쪽 인덱스 유일성은 보장하지 않는다. 같은 키로 컨텍스트를 다시 만들면 리셋되고(S2), relay seq를 그대로 신뢰한다(S4). 이번 점검에서 가장 중요한 결함이다.
- 할당: 패킷당 0회 시험이 있고, 퍼저를 25초 돌려 이상이 없었다.

**sdp/crypto.go (SDES)**
- 키는 b2b `caps`에서 레그마다 `crypto/rand`로 30바이트를 만든다. 답할 때 상대 tag와 suite를 쓰고 우리 키는 새 키다(SRT-012). offer의 두 suite 줄에 같은 키를 쓰지만 협상 결과는 하나뿐이라 재사용 문제가 없다.
- `usable`: 알려진 suite, 키 30바이트, 세션 파라미터 없음(UNENCRYPTED_SRTP 등 거부), lifetime 2^31 이상을 요구한다. 여러 키(`;`)가 있는 줄은 거부한다.
- 다운그레이드: required 정책은 RTP/AVP offer에 488로 답하고, 우리 SAVP offer에 AVP로 답하면 `SRTPOf`가 ErrNoCrypto를 내 `legOf`가 실패한다. 확인했다.
- 로그: `MaskSDP`와 `StripKeys`가 메시지 로그와 덤프에서 `inline:` 키와 `a=ice-pwd`를 가린다. INFO dtmf-relay 본문은 로그에서 통째로 빠진다. mctl `SRTPArgs`·`ICEArgs`의 `String()`은 키를 내지 않는다. mediasrv의 decode 오류 문구에도 값이 들어가지 않는다.

**stun/ 와 media/ice.go**
- MESSAGE-INTEGRITY: 길이 필드를 "MI 끝까지"로 고쳐 HMAC을 계산하고, MI 뒤에는 FINGERPRINT만 허용한다. 비교는 `hmac.Equal`(상수 시간)이다. FINGERPRINT는 CRC-32 ⊕ 0x5354554E이고 마지막 속성이어야 한다. RFC 5769 벡터 시험이 통과한다.
- 파서: 길이가 4의 배수인지, 헤더와 길이가 맞는지, 속성 경계와 패딩을 검사한다. 퍼저를 25초 돌려 이상이 없었다.
- 자격 증명: ufrag 8자, pwd 24자(144비트, `crypto/rand`), 레그마다 새로 만든다. ICE 재시작 때 둘 다 새로 만든다. USERNAME은 `localUfrag:remoteUfrag`로 정확히 비교한다. 경로 지명(USE-CANDIDATE)과 consent 갱신은 MI가 맞을 때만 일어나서, 인증 없이 미디어 방향을 바꿀 수는 없다. STUN 역다중화는 주소 필터보다 앞에 있지만, 경로를 바꾸려면 비밀번호가 필요하다.
- 남은 위험은 인증 실패 응답의 반사·증폭이다(S7).

**internal/certs 와 transport/tls.go**
- 버전과 스위트: TLS 1.2~1.3, 1.2는 ECDHE+AEAD만 허용하고, `RenegotiateNever`다. 0-RTT와 압축은 Go가 지원하지 않는다.
- 클라이언트 확인: `InsecureSkipVerify` 대신 `VerifyConnection`이 체인(KeyUsage ServerAuth, 중간 CA 포함)과 RFC 5922 이름을 모두 확인한다. 이 콜백은 재개된 세션에서도 호출되고, 세션 캐시는 쓰지 않는다. SNI는 이름 대상에만 넣는다.
- 이름 규칙: SAN의 SIP URI가 우선이고, 그다음 dNSName, SAN이 아예 없을 때만 CN을 본다. 와일드카드는 기본으로 거부하고, 설정하면 한 레이블만 허용한다(`a.b.example.com`은 거부). IP 대상은 IP SAN과 대조한다. 확인 이름은 SRV 대상이 아니라 원래 도메인(`hopDomain`·`domainOf`)이다. 나가는 연결 재사용 키는 (주소, 확인 이름)이라서 다른 도메인으로 확인한 연결을 섞어 쓰지 않는다.
- 서버 쪽: require는 `RequireAnyClientCert`와 `certs.Verify`(ClientAuth EKU)로 확인한다. request는 인증서를 보냈다면 반드시 검증한다. 검증된 인증서의 첫 도메인만 `Addr.Name`이 되고, SBC는 Proto가 TLS일 때만 그 이름을 쓴다. 검증되지 않은 이름이 트렁크 매핑에 들어가는 경로는 없다.
- 재읽기: 잠금 아래에서 원자적으로 바꾸고, 실패하면 옛 인증서를 유지한다. 만료되었거나 아직 유효하지 않은 인증서는 거부한다. 핸드셰이크 시간 제한은 5초이고 동시 핸드셰이크 상한이 있다.
- 관리 API TLS는 이 정책을 쓰지 않는다(S10).

**sbc/hide.go (AES-GCM 토큰)**
- AES-256-GCM에 96비트 무작위 nonce를 토큰마다 새로 쓴다(봉인 횟수가 2^32보다 훨씬 적어 충돌 위험이 무시할 만하다). base64url로 인코딩하고 토큰 길이 상한은 8 KiB다. 변조된 토큰은 403이다(시험 있음).
- 키 파일: 그룹이나 다른 사용자에게 권한이 하나라도 있으면 거부한다(종료 코드 2). 64자 hex 키를 한두 줄 받고, 봉인은 새 키로, 열기는 새 키와 옛 키로 한다. 재읽기에 실패하면 옛 키를 유지한다. 오류 메시지에는 줄 번호만 있고 키 값은 없다. `/config`에서는 `hide-key` 값(경로)도 가려진다. 키 파일이 없으면 무작위 키와 경고를 남긴다.
- 남은 위험은 토큰이 대화에 묶이지 않고 만료가 없다는 점이다(S6).

**obs/adminapi.go 와 internal/adminapi**
- 토큰은 환경 변수에서 읽고 비교는 상수 시간이다. 토큰이 없으면 관리 경로를 등록하지 않는다(404). `/healthz`·`/readyz`·`/metrics`만 열려 있다. 본문은 64 KiB로 제한한다(`ContentLength` 검사와 `MaxBytesReader`). 감사 로그에는 토큰과 본문이 없다. `/config`는 이름 기준으로 가린다(media-token, hide-key 확인).
- `GET /calls`의 번호는 가려진다. `DELETE /calls/{id}`는 Call-ID로 샤드를 고르고 1초 안에 답한다.
- 남은 위험은 인증 전 속도 제한이 없다는 점과(S5) TLS 스위트다(S10).

**transport/ws.go 와 internal/wsframe**
- 업그레이드: 요청은 16 KiB와 10초로 제한하고, GET, Upgrade·Connection 토큰, 버전 13, 16바이트 키, `sip` 하위 프로토콜이 필수다. Origin은 허용 목록으로 확인하고, 목록이 비어 있으면 Origin 없는 비브라우저만 받는다. 허용 목록이 비어 있을 때 브라우저 교차 출처 접속은 막힌다.
- 프레이밍: 클라이언트 프레임은 마스크 필수, 예약 비트 거부, 최소 길이 인코딩 강제, 64비트 길이의 최상위 비트 거부, 제어 프레임은 단편화 금지와 125바이트 이하다. 프레임마다, 그리고 단편 합계로 메시지 상한(64 KiB)을 적용한다. 메시지 하나에 SIP 메시지가 정확히 하나여야 한다. 텍스트 프레임은 UTF-8을 확인한다. 퍼저를 25초 돌려 이상이 없었다.
- wss는 TLS 핸드셰이크를 마친 뒤 업그레이드한다. 우리 쪽에서 WebSocket 연결을 열지는 않는다.

**신뢰 경계, 자원 한도, 비밀값, 기타**
- PAI: proxy `admit`에서 TrustedPeers 밖의 PAI를 SBC 번호 규칙보다 먼저 지운다. 번호 규칙이 PAI를 새로 만들지는 않는다. 헤더 정규화는 필수 헤더를 지우지 않는다. 번호 변환 결과는 `SafeUser`(32자, 안전 문자)로 확인한다. 정규식은 Go RE2라서 선형 시간이다.
- 한도: SRTP SSRC 표(16, S1 참고), SBC lastLog(4096에서 초기화), 카운터(10 000), CDR 큐(10 000, 넘치면 버리고 셈), 훅 큐, WS 메시지·업그레이드 크기, TLS 핸드셰이크 수, mctl digit_in(32자), INFO는 트랜잭션 표 한도를 따른다. 관리 API 속도 제한 표는 S5를 고치면서 상한이 필요하다.
- 등록: 비밀번호는 환경 변수에서만 읽고 파일과 `/config`에는 없다. 응답한 challenge의 realm이 같고 stale이 아니면 다시 보내지 않으며 재시도는 최대 2회다. 실패하면 지터가 있는 지수 대기로 다시 시도한다. TLS 등록은 next_hop 호스트 이름으로 확인한다. 등록 경로의 로그에는 비밀값이 없다.
- INFO: 대화가 Confirmed 상태이고 CSeq가 맞아야 받는다. 본문은 dtmf-relay만 받고, 숫자는 `0-9*#A-D`로 검증한다(mediasrv에서 다시 검증). 숫자는 로그에 남지 않는다.
- CDR: 번호는 기본으로 가린다. https 훅은 기본 `http.Client`로 시스템 루트와 호스트 이름을 확인한다. 토큰은 환경 변수에서 읽는다. 리다이렉트로 다른 호스트로 가면 Go가 Authorization 헤더를 빼므로 그쪽으로는 새지 않는다. 남은 문제는 스킴 검사다(S9).

집계: P0 0건, P1 3건(S1, S2, S3), P2 7건(S4~S10).
