# M5 스프린트 계획 (기능별, 2주 단위)

작성 2026-12-02. `m5-plan.md`(단계, 기능, 결정)와 `requirements/m5.md`(기능별 요구사항 명세)의 실행 계획이다. 스프린트 하나에 기능 한두 개를 통째로 넣어서, 스프린트가 끝나면 그 기능이 완료 기준까지 닫히게 짰다.

**가정**
- D-39: 지금 시작한다. S1은 12/03(목)에 시작한다. 날짜는 S1 리뷰 때 실제 속도를 보고 다시 잡는다. M3와 M4는 계획보다 훨씬 빨리 끝났으므로, 아래 날짜는 늦은 쪽의 한계로 본다.
- D-40: DTLS-SRTP(F8)는 M6으로 넘긴다. ①이나 ②로 정해지면 S4에 넣는다(6장).
- D-41~D-43은 `m5-plan.md` 9장의 제안을 따른다.
- 휴일: 12/25, 1/1, 설 연휴 2/5(금)·2/8(월, 대체 공휴일 가정)

## 1. 스프린트 한눈에

| 스프린트 | 기간 | 작업일 | 단계 | 기능 | 끝에 |
| --- | --- | --- | --- | --- | --- |
| S1 | 12/03(목) ~ 12/15(화) | 9 | A 보안 기반 | **F0 M4 이월**, **F1 SIP over TLS** | 스프린트 리뷰 |
| S2 | 12/16(수) ~ 12/29(화) | 9 | A 보안 기반 | **F2 봇 엔진 TLS**, **F3 SRTP와 SDES** | 스프린트 리뷰 |
| S3 | 12/30(수) ~ 01/12(화) | 9 | B 경계와 운영 | **F4 SBC 정책**, **F5 CDR** | 스프린트 리뷰 |
| S4 | 01/13(수) ~ 01/26(화) | 10 | B 경계와 운영 + C 단말 | **F6 관리 API**, **F7 SIP over WebSocket**, **F9 ICE-lite** | 스프린트 리뷰 |
| S5 | 01/27(수) ~ 02/09(화) | 8 | C 단말과 확장 | **F10 벤더 프로파일**, **F11 Outbound와 등록**, 밀린 항목, 랩 종합 | 스프린트 리뷰 |
| 게이트 | 02/10(수) ~ 02/16(화) | 5 | — | 에이전트 검수 5종(암호 코드 집중 포함), 랩 종합, 결함 수정, 판정 | **M5 게이트 (02/16)** |

진행 방식은 M4와 같다.

| 언제 | 무엇 | 누가 |
| --- | --- | --- |
| 첫날 | 계획: 백로그 확정, 결정이 필요한 것 제시 | Claude가 안을 내고 사용자가 확정 |
| 매일 | 작업 목록 갱신, 막힌 것만 알림 | Claude |
| 둘째 주 목요일 | 랩·교차 확인 요청: 절차와 명령을 미리 보냄 | Claude → 사용자 |
| 마지막 날 | 리뷰: 완료 기준 대조, 데모(랩 증빙), 넘길 것 | 함께 |
| 리뷰 직후 | 회고 한두 줄을 9장에 기록 | 함께 |

**완료 정의(DoD), 모든 스프린트 공통**
1. `go vet`, gofmt, golangci-lint(gocyclo 30 포함)가 0건이다. 새 함수는 복잡도 15 이하를 목표로 한다.
2. `go test ./... -race`가 통과하고, 그 스프린트의 접두어를 `reqcheck -prefix`에 켰다(`requirements/m5.md` 12.13).
3. 새 코드에는 `// req:` 태그가 붙은 시험이 있고, 핵심 분기는 변이 검사로 시험이 실제로 잡아내는지 확인했다.
4. 새 파서와 코덱에는 퍼저가 있고 CI 야간 작업에 등록했다. 암호 코드에는 RFC 시험 벡터가 있다.
5. 커버리지 80 % 이상, 스모크 전부 통과, 랩 회귀 1회(직접 연결 모드 `summary.txt` 모두 PASS).
6. 문서(요구사항 상태, 결정, 운영 문서의 플래그와 지표)를 갱신하고, 커밋, PR, CI 녹색, 사용자 컴퓨터 동기화를 마쳤다.

공수는 Claude 작업일 기준 추정이다. 항목 ID는 `S<스프린트>-<번호>`다.

---

## 2. S1 (12/03 ~ 12/15): F0 M4 이월 + F1 SIP over TLS

**목표**: M4 잔여를 닫고, SIP가 TLS로 오가며 인증서를 도메인으로 확인한다.
**완료 기준**: TLS-001~025가 자동 시험으로 연결되고, Asterisk TLS 트렁크 랩(TLS-026)이 PASS다.

### F0 M4 이월

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S1-01 | RFR-018 시험 보강 | early UAS 대화를 대화 표에 올리고, UAS 쪽 early Replaces 481 경로 시험을 다시 쓴다. 변이(조건 삭제)로 확인 | `ua/server.go`, `ua/replaces_test.go` | RFR-018 | 0.5 | 변이에서 실패 |
| S1-02 | 포킹 두 번째 2xx 정리 옵션 | `sipproxy -fork-cleanup`: 첫 2xx 뒤 다른 To 태그 2xx를 넘기고, proxy가 ACK와 BYE를 보냄. 기본 끔 | `proxy/fork.go`, `cmd/sipproxy` | CMP-001 | 1 | 켬·끔 시험, 스모크 `sipproxy_fork.py`에 경우 추가 |
| 사용자 | 랩 재확인 | M4 수정이 든 코드로 `field-test-m3.md` 17장 실행 | 랩 | (증빙) | — | `summary.txt` 공유 |

### F1 SIP over TLS

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S1-03 | 인증서 모듈 | PEM 체인·키 읽기, 시작 검사, `atomic.Pointer` 교체, `GetCertificate`, 만료 지표와 경고, SIGHUP 다시 읽기 | `internal/certs` (새) | TLS-021~023 | 1 | 교체 시험, 만료 경고 |
| S1-04 | 자체 CA 시험 도구 | 시험용 CA, 서버·클라이언트 인증서 생성기(SAN 조합, 만료, 와일드카드) | `internal/certs/certtest` | — | 0.5 | 다른 시험이 사용 |
| S1-05 | TLS 전송 | `transport.TCP`의 연결 표·프레이밍·쓰기 큐를 재사용하고 연결 생성만 `crypto/tls`로. 수신, 발신, SNI, 재사용, 응답 경로, 유휴, 연결 상한, 핸드셰이크 시간 제한과 동시 상한 | `transport/tls.go` | TLS-001~007 | 2 | TCP 시험을 TLS로도 통과 |
| S1-06 | 프로토콜 설정 | 버전, 스위트 허용 목록, 재협상·0-RTT·압축 끔 | `transport/tls.go` | TLS-008~010 | 0.5 | 허용 밖 거부 |
| S1-07 | 인증서 확인 | RFC 5922 이름 대조(원래 SIP 도메인, SAN 우선순위, 와일드카드 기본 거부), 실패 시 다음 대상, 상호 인증과 상대 도메인 전달 | `transport/tlsverify.go`, `ua` | TLS-011~016 | 1.5 | 표 시험 |
| S1-08 | SIPS 규칙 | SIPS 구간 강제, Contact·Record-Route sips, `transport=tls` 처리, resolver의 SIPS 결과로 연결, `Mux`에 tls | `ua/uac*.go`, `proxy/route.go`, `resolve`, `transport/mux.go` | TLS-017~020 | 1 | 평문 송신 0건 |
| S1-09 | 지표와 플래그 | 핸드셰이크 성공·실패(원인별), 연결 수, 버전. vbgw·sipproxy·echobot에 `-tls-*` 플래그 | `cmd/*`, `obs` | TLS-024 | 0.5 | `/metrics`, 잘못된 플래그 종료 코드 2 |
| S1-10 | 퍼저와 스모크 | TLS 위 프레이밍 퍼저 CI 등록, `test/smoke/tls.py`(echobot TLS 호, 틀린 SAN 거부) | `transport`, `test/smoke`, `ci.yml` | TLS-025 | 0.5 | CI 녹색 |
| S1-11 | 랩 TLS 단계 | Asterisk `transport-tls`(자체 CA) 구성, 단계 스크립트와 판정 추가 | 랩 스크립트, `field-test-m3.md` | TLS-026 | 0.5 | 절차 문서 |
| 사용자 | 랩 실행 | TLS 단계 실행, 캡처 공유 | 랩 | TLS-026 | — | PASS |

공수 합계 약 9.5일. 넘치면 S1-02(포킹 정리)를 S5로 미룬다.

---

## 3. S2 (12/16 ~ 12/29): F2 봇 엔진 TLS + F3 SRTP와 SDES

**목표**: 봇 엔진 연결과 미디어가 암호화된다.
**완료 기준**: BTL-001~009, SRT-001~024가 자동 시험으로 연결되고, Mac 교차 확인(BTL-010)과 Asterisk SDES 랩(SRT-025)이 PASS다.

### F2 봇 엔진 연결 TLS

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S2-01 | wss 클라이언트 | `wss://`면 TLS 연결 뒤 핸드셰이크, 호스트 이름 확인, 클라이언트 인증서, 토큰 유지 | `vbg/ws` | BTL-001, 003~005 | 0.5 | 시험 |
| S2-02 | grpcs 클라이언트 | TLS + ALPN h2, 실패 처리 | `vbg/grpc` | BTL-002 | 0.5 | ALPN 없는 서버 거부 |
| S2-03 | 대상·상태 검사·경고 | `Targets`의 TLS 실패 원인, 30초 건너뛰기, probe TLS, 평문 공인 대상 경고, 인증서 다시 읽기 | `vbg/targets.go`, `cmd/vbgw-media` | BTL-006~009 | 0.5 | 지표, 경고 |
| S2-04 | 시험 봇 엔진 TLS | `test/botengine`에 `-tls-cert` 수신, 스모크 `vbgw_bot.py`에 wss·grpcs 경우 | `test/botengine`, `test/smoke` | — | 0.5 | 스모크 PASS |
| 사용자 | Mac 교차 확인 | `run_ws.sh`, `run_grpcio.sh`의 TLS 판 실행 | Mac | BTL-010 | — | PASS |

### F3 SRTP와 SDES

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S2-05 | SRTP 코덱 | 키 유도, AES-CM, HMAC-SHA1 80/32, ROC 추정, 재생 창, 받는 순서, 할당 0 | `srtp` (새) | SRT-001~006, 009 | 2 | RFC 3711 부록 B 벡터, `AllocsPerRun` 0 |
| S2-06 | SRTCP와 키 수명 | SRTCP 인덱스·E 플래그, 수명 카운터와 경고·송신 중단 | `srtp` | SRT-007, 008 | 0.5 | 벡터, 작은 상한 시험 |
| S2-07 | SDES | `a=crypto` 읽기·쓰기, 제안·응답, 정책(required·optional·off), 488, 키 생성, 재협상 시 교체, lifetime·MKI | `sdp`, `ua/oan.go` | SRT-010~017 | 1.5 | 표 시험 |
| S2-08 | 미디어 경로 연결 | `media.Session` 송수신에 보호·해제, 레그별 컨텍스트, 녹취·봇은 복호 PCM, 지표 | `media`, `mediasrv` | SRT-020~022 | 1 | 루프백 브리지 시험 |
| S2-09 | 키 전달과 비노출 | `mctl.StartArgs.SRTP`, b2b가 협상 결과 전달, `obs/mask.go`에 inline 키 마스킹, mctl 덤프 가림 | `mctl/ops.go`, `b2b`, `obs` | SRT-018, 019 | 0.5 | 로그·덤프에 키 0건 |
| S2-10 | 퍼저·성능 | `FuzzSRTPUnprotect` CI 등록, 벤치마크와 `sizing.md` 갱신, `vbgw -srtp` 플래그와 운영 문서 | `srtp`, `docs/sizing.md`, `docs/operations-vbgw.md` | SRT-023, 024 | 0.5 | 측정값 기록 |
| S2-11 | 랩 SDES 단계 | Asterisk `media_encryption=sdes` 구성, 캡처 판정(평문 RTP 0건) | 랩 스크립트 | SRT-025 | 0.5 | 절차 문서 |
| 사용자 | 랩 실행 | SDES 단계 실행, 캡처 공유 | 랩 | SRT-025 | — | PASS |

공수 합계 약 9.5일. 넘치면 S2-06의 키 수명 재협상 부분을 S3로 미룬다(송신 중단은 남긴다).

---

## 4. S3 (12/30 ~ 01/12): F4 SBC 정책 + F5 CDR

**목표**: 신뢰 경계에 정책이 서고, 모든 호가 기록된다.
**완료 기준**: SBC-001~027, CDR-001~013이 자동 시험으로 연결되고, 은닉 모드 랩(SBC-028)이 PASS다.

### F4 SBC 정책

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S3-01 | 규칙 파일 | JSON 스키마, 검사(모르는 키, CIDR, 정규식, 중복), 원자적 다시 읽기, 호별 규칙 고정, 적용 횟수 지표 | `sbc` (새) | SBC-023~026 | 1 | 오류 표, 다시 읽기 시험 |
| S3-02 | 트렁크 매핑과 수용 제어 | 출발지·TLS 도메인으로 트렁크, 동시 호·초당 호 상한, 차단 목록, 원인별 지표, 로그 줄이기 | `sbc`, `ua/server.go` | SBC-001~005 | 1 | 503·403 시험 |
| S3-03 | 헤더 정규화 | 들어오는·나가는 허용·제거 목록, 필수 헤더 보존, User-Agent·Server | `sbc`, `b2b/bleg.go`, `proxy` | SBC-006~009 | 0.5 | 표 시험 |
| S3-04 | 번호 변환 | 방향별 규칙, 첫 일치, 결과 검증, CDR 전후 기록 | `sbc`, `b2b` | SBC-010~014 | 1 | 표 시험 |
| S3-05 | B2BUA 은닉 확인 | 바깥 레그 Call-ID·Contact·Via·SDP에 안쪽 주소가 없는지 시험으로 고정 | `b2b` | SBC-015 | 0.5 | 루프백 시험 |
| S3-06 | proxy 은닉 모드 | Via 접기와 암호 토큰(AES-GCM, 시작 시 키), Record-Route 바꾸기와 복원, 재시작 뒤 거부, 위험 헤더 제거 | `proxy`, `cmd/sipproxy` | SBC-016~019 | 2 | 왕복·변조 시험 |
| S3-07 | 미디어 정책 | 강제 앵커링, 코덱 허용 목록과 488, 트렁크별 SRTP 정책 | `sbc`, `b2b`, `sdp` | SBC-020~022 | 0.5 | 표 시험 |
| S3-08 | 퍼저와 랩 | `FuzzSBCRules` CI 등록, 은닉 모드 랩 단계(캡처 판정) | `sbc`, 랩 | SBC-027, 028 | 0.5 | CI 녹색, 절차 문서 |
| 사용자 | 랩 실행 | 은닉 모드 단계, 상한 초과 호 | 랩 | SBC-028 | — | PASS |

### F5 CDR

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S3-09 | 레코드와 원인 | 스키마, 원인 코드표, 종료 경로마다 원인 채우기, B 레그 시도 목록, 미디어 품질 | `cdr` (새), `b2b/sweep.go`, `b2b/events.go` | CDR-001, 002, 010~012 | 1 | 종료 경로별 표 시험 |
| S3-10 | 출력 | 마스킹, JSON lines, 크기·시간 회전, 비차단 큐와 넘침 지표, 쓰기 실패 처리, 드레인 때 비우기 | `cdr` | CDR-003~005, 008, 009 | 1 | 회전·실패 주입 시험 |
| S3-11 | 훅 | 묶음 POST, 지수 재시도, 큐 상한, TLS 확인, 토큰 | `cdr` | CDR-006, 007 | 0.5 | 실패 서버 시험 |
| S3-12 | 스모크 | `vbgw_bot.py` 끝에 CDR 줄 수와 원인 확인 | `test/smoke` | CDR-013 | 0.5 | 스모크 PASS |

공수 합계 약 10일. 넘치면 S3-11(훅)을 S5로 미룬다. 파일 출력만으로도 게이트 기준 5번은 충족된다.

---

## 5. S4 (01/13 ~ 01/26): F6 관리 API + F7 SIP over WebSocket + F9 ICE-lite

**목표**: 운영자가 재시작 없이 조치할 수 있고, 브라우저 단말의 시그널링과 ICE 경로가 열린다.
**완료 기준**: ADM-001~010, WSK-001~012, ICE-001~016이 자동 시험으로 연결되고, 브라우저 교차 확인(WSK-013, ICE-017)이 PASS다.

### F6 관리 API

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S4-01 | 인증·제한·감사 | Bearer 토큰(상수 시간), 미설정 시 닫힘, 선택적 TLS, 본문·속도 제한, 감사 로그 | `obs/admin.go` | ADM-001, 002, 008, 009 | 0.5 | 401·413·429 시험 |
| S4-02 | 호 조회와 종료 | `GET /calls`(`PostShard`로 샤드별 수집, 1초 제한), `DELETE /calls/{id}`(BYE와 Reason, CDR `admin`) | `b2b`, `cmd/vbgw` | ADM-003, 004 | 1 | 루프백 시험 |
| S4-03 | 설정·다시 읽기·미디어 | `GET /config`(비밀 가림), `POST /reload`(인증서, SBC 항목별 결과), `GET /media` | `cmd/vbgw`, `cmd/sipproxy` | ADM-005~007, 010 | 0.5 | 출력 시험, `vbgw_config.py` 확장 |

### F7 SIP over WebSocket

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S4-04 | 프레이밍 공유 | `vbg/ws`의 프레이밍을 `internal/wsframe`으로 옮김(동작 변화 없음), 서버 쪽(마스크 검사) 추가 | `internal/wsframe` (새), `vbg/ws` | WSK-005, 012 | 1 | 기존 VBG 시험·`FuzzWSFrame` 통과 |
| S4-05 | WS 전송 | 서버 핸드셰이크, `sip` 하위 프로토콜, Origin, 메시지 단위, Via WS/WSS, 연결 기반 응답과 대화 안 요청, 끊김 처리, Ping·유휴, 크기·연결 상한, wss 인증서 | `transport/ws.go`, `transport/mux.go` | WSK-001~004, 006~011 | 2 | 표 시험, 루프백 호 |
| S4-06 | 브라우저 시험 페이지 | SIP.js 또는 JsSIP 페이지(시험 도구, D-22), 사용 절차 | `test/webrtc` | — | 0.5 | 절차 문서 |

### F9 STUN과 ICE-lite

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S4-07 | STUN | 메시지 읽기·쓰기, Binding 응답, MESSAGE-INTEGRITY, FINGERPRINT, 420, 시험 벡터, 퍼저 | `stun` (새) | ICE-001~007 | 1.5 | RFC 5769 벡터, CI 퍼저 |
| S4-08 | ICE-lite 미디어 | SDP 속성, 점검 응답, controlled 역할, 지명과 경로 확정, 지명 전 기본 후보, rtcp-mux, 재시작, 동의 점검 타이머, 첫 바이트 다중화 | `media`, `mediasrv`, `sdp`, `b2b` | ICE-008~016 | 2 | 표 시험, 루프백 |
| 사용자 | 브라우저 교차 확인 | 시험 페이지로 wss 호와 ICE 점검(소리는 D-40에 따라) | Mac | WSK-013, ICE-017 | — | 로그 공유 |

공수 합계 약 10일. 넘치면 ICE-014(재시작)와 ICE-015(동의 점검)를 S5로 미룬다.

---

## 6. (선택) F8 DTLS-SRTP를 M5에 넣을 때

D-40에서 ①(직접 구현, 3~4주)이나 ②(pion/dtls, 1주)를 고르면 다음처럼 바꾼다.

| 선택 | 바꾸는 것 |
| --- | --- |
| ② pion/dtls | S4에 `S4-10 DTLS-SRTP`(DTL-001~010, 1주)를 넣고, F10을 M6으로 보낸다. `test/depcheck`에 외부 모듈 예외를 하나 둔다 |
| ① 직접 구현 | S6(2주)을 새로 두고 게이트를 2/26로 미룬다. 보안 관점 검수를 DTLS만 따로 한 번 더 한다 |

---

## 7. S5 (01/27 ~ 02/09): F10 벤더 프로파일 + F11 Outbound와 등록 + 랩 종합

**목표**: 장비별 차이를 프로파일로 맞추고, 등록 트렁크와 NAT 뒤 흐름을 유지한다. 전체 랩을 다시 돌린다.
**완료 기준**: CMP-002~007, REG-001~005·018~020, OUT-001~008이 자동 시험으로 연결되고, 프로파일 랩(CMP-008)과 등록 트렁크 랩(OUT-009)이 PASS다.

### F10 벤더 호환 프로파일

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S5-01 | 프로파일 틀 | 트렁크 속성 `profile`, 내장 `generic`·`asterisk`, 100rel·발신번호 헤더·세션 타이머·코덱 순서 | `sbc`, `ua`, `b2b` | CMP-002, 003, 005~007 | 1 | 표 시험 |
| S5-02 | SIP INFO DTMF | `application/dtmf-relay` 수신을 봇 DTMF 이벤트로, 송신도 INFO로 | `ua`, `b2b` | CMP-004 | 1 | 루프백 시험 |

### F11 Outbound와 계정 등록

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S5-03 | 등록 클라이언트 | REGISTER 작성, 재등록 타이머(샤드 시계), 401·407 인증, 423, 해제, 실패 대기, readyz 원인, 여러 트렁크 | `ua/register.go` (새), `cmd/vbgw` | REG-001~005, 018~020 | 1.5 | 가상 시계 시험 |
| S5-04 | Outbound | instance-id 저장, reg-id, `Supported: outbound, path`, `ob`, CRLF·STUN keepalive, Flow-Timer, flow 실패 시 재등록, 여러 flow | `ua`, `transport`, `stun` | OUT-001~008 | 2 | 가상 시계 시험 |
| S5-05 | 랩 등록 단계 | Asterisk `type=registration` 트렁크, 연결 끊기 뒤 재등록 판정 | 랩 | OUT-009 | 0.5 | 절차 문서 |

### 마무리

| ID | 항목 | 세부 작업 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- |
| S5-06 | 밀린 항목 | S1~S4에서 넘어온 것: D-45 `-hide-key` 키 파일과 두 키 교체(SBC-018), proxy 상한 지표 이름(`pending_invites`), ICE 재시작 때 우리 자격 증명 갱신, SRT-026 | 1.5 | 목록 0 |
| S5-07 | 랩 종합 시험 | `field-test-m3.md`에 M5 단계(TLS, SDES, 은닉, 프로파일, 등록)를 넣은 종합 시험 절차 | 0.5 | 절차 문서 |
| 사용자 | 랩 종합 실행 | 전체 단계 실행 | — | PASS |

공수 합계 약 7.5일(작업일 8일). 넘치면 OUT-008(여러 flow)과 S3·S4에서 넘어온 P2 항목을 M6으로 보낸다.

---

## 8. 게이트 (02/10 ~ 02/16, D-44: 스프린트를 모두 마친 뒤 한 번)

| ID | 항목 | 세부 작업 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- |
| G-01 | 에이전트 검수 | RFC, 보안, 설계, 기능, 서비스 다섯 관점. 보안은 암호 코드(srtp, stun, certs, 은닉 토큰)를 따로 본다(중간 게이트가 없으므로 하루를 따로 잡는다) | 2 | 보고서 `docs/review-m5.md` |
| G-00 | 랩 종합 | 아직 닫지 않은 I 유형(TLS-026, BTL-010, SRT-025, SBC-028, WSK-013, ICE-017, CMP-008, OUT-009)을 랩 종합에서 몰아 확인 | 1 | 증빙 |
| G-02 | 반영과 판정 | P0·P1 수정, `m5-gate.md`, 요구사항 상태, `architecture.md`(새 패키지), README 갱신, 리뷰어 승인 | 2 | 판정 |

게이트 기준은 `m5-plan.md` 8장에 있다.

---

## 9. 기능별 진행표 (요약)

| 기능 | 스프린트 | 요구사항 | 랩·교차 확인 | 미룰 수 있는 부분 |
| --- | --- | --- | --- | --- |
| F0 M4 이월 | S1 | RFR-018, CMP-001 | 17장 재실행 | CMP-001 → S5 |
| F1 SIP over TLS | S1 | TLS-001~026 | Asterisk TLS | — (P0) |
| F2 봇 엔진 TLS | S2 | BTL-001~010 | Mac websockets·grpcio | — (P0) |
| F3 SRTP와 SDES | S2 | SRT-001~025 | Asterisk SDES | 키 수명 재협상 → S3 |
| F4 SBC 정책 | S3 | SBC-001~028 | 은닉 캡처 | — |
| F5 CDR | S3 | CDR-001~013 | — | 훅 → S5 |
| F6 관리 API | S4 | ADM-001~010 | — | — |
| F7 SIP over WebSocket | S4 | WSK-001~013 | 브라우저 | — |
| F8 DTLS-SRTP | (M6) | DTL-001~010 | 브라우저 | D-40 |
| F9 ICE-lite | S4 | ICE-001~017 | 브라우저 | 재시작·동의 점검 → S5 |
| F10 벤더 프로파일 | S5 | CMP-002~008 | Asterisk | 전체 → M6 |
| F11 Outbound·등록 | S5 | REG-001~005·018~020, OUT-001~009 | Asterisk 등록 | 여러 flow → M6 |

## 10. 회고 기록

(스프린트 리뷰 직후 한두 줄씩 적는다.)

## 11. 진행 기록

| 날짜 | 스프린트 | 한 일 | 커밋 |
| --- | --- | --- | --- |
| 12/03 | S1 F0 | RFR-018: UAS early 대화를 Replaces 조회에 올려 481 경로를 실제로 시험(조건을 지우면 실패). CMP-001 `sipproxy -fork-cleanup`(두 번째 2xx 대화를 ACK·BYE로 정리, 기본 끔). D-39~D-43 임시 적용, `CLAUDE.md` | ad24837 |
| 12/03 | S1 F1 | `internal/certs`(읽기·교체·만료 경고·RFC 5922 이름 확인), TLS 전송(TCP 재사용, 핸드셰이크 제한, 클라이언트 인증), UA·proxy SIPS 규칙과 TLS 다음 구간, `internal/tlsflag`(vbgw·sipproxy·echobot), `tools/mkcert`, 스모크 `tls.py`, 퍼저 | a5ce7c9, d6bfa7d, bf61348 |
| 12/03 | S2 F2 | 봇 엔진 `wss://`·`grpcs://`(ALPN h2), `-bot-ca/-bot-cert/-bot-key`, TLS 실패 집계와 30초 보류, 평문 공인 대상 경고, 스모크 `vbgw_bot_tls.py` | ae79795 |
| 12/03 | S2 F3 | `srtp` 패키지(RFC 3711 벡터, 할당 0, 약 1.9 µs), SDES(`sdp`), 미디어 경로·mctl·b2b 연결, `vbgw -srtp`, a=crypto 키 마스킹, 지표, 스모크 `srtp.py`, 랩 `LAB_SECURE=1`(`field-test-m3.md` 18장) | 3d55c38 |

| 12/03 | 일정 | D-44: 중간 게이트(M5-A, M5-B)를 없애고 S5 뒤 게이트 한 번 | 976f881 |
| 12/03 | S3 F4 | `sbc` 패키지(트렁크, 수락 제어, 헤더·번호 규칙, 코덱·SRTP 정책, SIGHUP), B2BUA 연결, proxy 연결과 토폴로지 은닉(D-45), `-sbc-rules`, `-hide-topology`, `FuzzSBCRules` | 746a74e |
| 12/03 | S3 F5 | `cdr` 패키지(원인 14개, 마스킹, JSON lines 회전, 비차단 큐, 훅 재시도), 종료 경로마다 원인, 미디어 품질·녹취 이름(release 응답), `-cdr-dir`, `-cdr-hook`, 스모크 확인 | 45d9103 |
| 12/03 | S4 F6 | 관리 API(토큰, TLS, 제한, 감사), `/calls`, `DELETE /calls/{id}`, `/media`, `/config`, `/reload`, `/drain`에 토큰 | cd44747 |
| 12/03 | S4 F7 | `internal/wsframe`(vbg/ws에서 분리), TCP 전송의 WebSocket 모드(ws, wss), `-ws-*`, 스모크 `ws.py`, 브라우저 페이지 `test/webrtc` | 42b4a89 |
| 12/03 | S4 F9 | `stun` 패키지(RFC 5769 벡터, 퍼저), ICE-lite 에이전트와 다중화, rtcp-mux, SDP, mctl, `vbgw -ice` | 5dd5183 |

| 12/04 | S5 시작 | `m5-s5` 브랜치(main에서). CI 커버리지 단계가 실패한 시험을 보여 주게 함. 그 원인으로 보이는 순서 의존 시험(TestAdminCalls) 수정 | d062028, 320a907 |
| 12/04 | S5-06 | D-45 `-hide-key`(두 키 교체), `sbc_pending_invites`, ICE 재시작 때 우리 자격 증명 갱신. SRT-026은 M6으로(D-46 임시) | 676cb6a |
| 12/04 | S5 F10 | 트렁크 프로파일(generic, asterisk, 파일 정의), B 레그 100rel·발신번호·세션 타이머·코덱 순서, INFO DTMF(ua InfoHandler, mctl digit_in) | 320a907 |
| 12/04 | S5 F11 | `ua.Registration`(REGISTER, 갱신, 인증, 423, 해제, 실패 대기), Outbound(instance, reg-id, ;ob, STUN·CRLF keepalive, 흐름 실패 재등록), `vbgw -register`, readyz, 스모크 `vbgw_register.py` | 73227c8 |
| 12/04 | S5-05/07 | 랩 모드 `LAB_M5=1`(등록·프로파일, `m5/flap.sh`), `LAB_PROXY=1 LAB_HIDE=1`(은닉), `analyze_m5.py`, `field-test-m3.md` 19장 | 852f88f |

| 12/04 | G-01 | 에이전트 검수 다섯 관점(P0 0, 합친 P1 23). P1 23건과 P2 몇 건 수정, 회귀 시험, `docs/review-m5.md`, 원본 보고서 `docs/review-m5/`. D-47(TLS Contact 기본 `;transport=tls`, `sips` 옵션) 사용자 확정 | 0fb41d0~ |

| 12/10 | G-02 | `docs/m5-gate.md`: 기준 9개 중 8개 충족, 기준 7(브라우저)은 D-56으로 M6 S4. Claude 판정 조건부 통과, 같은 날 사용자 승인(M5 게이트 통과) | |

G-01 상태(12/04): P1 모두 고침(`review-m5.md` 2장). 남은 P2는 3장. 남은 게이트는 G-00(랩, 사용자)과 G-02(판정 문서).

S5 상태(12/04):

- 코드 끝. 남은 것은 M5 게이트(G-00 랩 종합, G-01 에이전트 검수, G-02 판정)다.
- 범위 조정: SRT-026(키 수명 재협상)은 M6으로(D-46, 임시). 토폴로지 은닉 랩 판정(SBC-028)은 proxy가 바꿀 수 있는 헤더(Via, Record-Route, Route, 장비 이름)로 한정했다. From, To, Contact, SDP는 B2BUA의 일이다.
- 랩 한계: 이 작업 환경에는 Docker가 없어 LAB_M5, LAB_HIDE 모드는 문법 검사와 합성 캡처로만 확인했다. 첫 실행에서 손볼 곳이 나올 수 있다.
- 기타: 저장소 루트에 `korean_lunar_calendar-0.4.0-py3-none-any.whl`이 커밋되어 있다(07d550b). 이 프로젝트와 관계없어 보여 사용자에게 확인을 요청했다.

S3·S4 상태(12/03):

- 남은 것: 은닉 모드 랩 캡처(SBC-028), 브라우저 교차 확인(WSK-013, ICE-017). 브라우저와 소리까지 가려면 DTLS-SRTP(F8, M6)가 있어야 한다.
- 범위 조정: proxy의 `max_calls`는 진행 중인 첫 INVITE 트랜잭션 수다(proxy는 대화를 모른다, D-45). 토폴로지 은닉은 stateful 모드만 하고, Via는 토큰에 담지 않고 서버 트랜잭션에서 되살린다(SBC-016 문구 수정).
- 동작 변경: `POST /drain`은 관리 토큰이 있어야 한다(ADM-001). 토큰이 없으면 경로가 없다.
- 남긴 것: ICE 재시작 때 우리 쪽 자격 증명은 그대로다(상대 것만 바뀌어도 점검 상태는 새로 시작한다). RFC 8445 §9는 양쪽 모두 바꾸라고 한다. S5에서 re-INVITE 응답의 자격 증명을 새로 만든다.

S1·S2 중간 상태(12/03):

- 남은 것: 랩 실행(TLS-026, SRT-025), Mac 교차 확인(BTL-010). 검수는 M5 게이트로 모았다(D-44).
- 범위 조정: SRT-008의 "90 %에서 재협상"은 SRT-026으로 떼어 S3 이후로 미뤘다(계획의 S2 공수 메모대로). 경고 지표와 상한에서의 송·수신 중단은 S2에 들어갔다.
- 동작 변경: B2BUA가 A의 제안에 답할 수 없으면(공통 코덱 없음, SRTP 정책 위반) B 레그를 걸기 전에 488로 끝낸다. 전에는 B 레그를 건 뒤 A 응답 단계에서 실패했다.
- 교차 확인 한계: libsrtp 기반 참조 구현으로 패킷을 대조하려던 시도는 이 작업 환경에서 허용되지 않았다. RFC 3711 부록 B의 키 유도·키 스트림 벡터는 일치하고, 패킷 단위 교차 확인은 Asterisk(libsrtp) 랩(SRT-025)으로 한다.
