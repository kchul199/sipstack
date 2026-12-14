# M6 스프린트

계획은 `m6-plan.md`, 명세는 `requirements/m6.md`다. 결정 D-48~D-55는 Claude 제안대로 임시 적용했고(2026-12-04, 사용자가 S1~S3 진행을 지시), 2026-12-09 사용자가 모두 확정했다. 공수는 Claude 작업일이다.

## 1. S1 — 운영 신뢰성 기반

**완료 기준**: 13.1~13.3의 U·L 항목이 자동 시험과 연결되고, 성능 측정 결과가 `sizing.md`에 들어간다. 소크 도구로 1시간 짧은 소크를 한 번 돌린다(이 작업 환경, 참고용).

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S1-01 | M5 P2 보안 | 인증 안 된 STUN 무응답, 관리 API TLS AEAD만 | `media/ice.go`, `internal/adminapi` | ICE-018, ADM-011 | 0.5 |
| S1-02 | M5 P2 운영 | 감사 로그 키, 등록 이름 중복, 드레인 시작 때 등록 해제, 다시 읽기 관측, 트렁크 0개 거부, CDR 남은 수와 4xx | `cmd/*`, `sbc`, `cdr` | ADM-012, REG-021·022, SBC-029·030, CDR-014·015 | 1.5 |
| S1-03 | depcheck 허용 목록 | vbgw를 허용 목록으로 | `test/depcheck` | OPS-014 | 0.5 |
| S1-04 | 런타임 지표 | 고루틴, 힙, fd, GC | `obs`, `cmd/vbgw-media` | SOK-009 | 0.5 |
| S1-05 | 부하 도구 | sipsim `-calls`, `-rtp` | `tools/sipsim` | SOK-001 | 1 |
| S1-06 | 소크 수집·판정 | `tools/soak`: scrape(CSV), analyze(판정, SVG 그래프), sample(프로세스 CPU·RSS) | `tools/soak` | SOK-002~006 도구, PRF-001 | 1.5 |
| S1-07 | 성능 측정 | echobot·vbgw에 N호를 걸고 호당 값, `sizing.md`, 기본 상한 정리 | `test/perf`, `docs/sizing.md` | PRF-001~003 | 1 |
| S1-08 | 소크 절차서 | 실행 절차, 판정, 보고서 형식 | `docs/soak.md` | SOK-008 | 0.5 |

## 2. S2 — 상호 운용

**완료 기준**: FreeSWITCH 랩 모드가 준비되고(이 환경에는 Docker가 없어 실행은 사용자 몫), `freeswitch` 프로파일과 상호 운용 표가 있다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S2-01 | FreeSWITCH 랩 | compose, 설정(직접, 등록, TLS·SRTP), 마무리 스크립트, 분석기 | `test/field/lab`, `test/field/analyze_fs.py` | IOP-001~003 | 2 |
| S2-02 | SBC 랩 다시 | 절차와 판정을 M6 기준으로 | `field-test-m3.md` | IOP-004 | 0.5 |
| S2-03 | 상호 운용 표 | 장비 × 기능, 근거 | `docs/interop.md` | IOP-005 | 0.5 |
| S2-04 | 프로파일 | `freeswitch`, 문서 | `sbc/profile.go`, `operations-vbgw.md` | CMP-009·010 | 0.5 |

## 3. S3 — 연동 기능과 G.722

**완료 기준**: 13.6, 13.7의 U 항목이 자동 시험과 연결된다. 봇 규격 v0.4가 문서에 있다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S3-01 | 3xx 다시 걸기 | UAC 재시도, 상한, 루프 | `ua/uac_response.go` | UAC-018·019 | 1 |
| S3-02 | Q.850 원인 | Reason 파서, CDR, 봇 end | `syntax`, `b2b`, `cdr`, `vbg` | RSN-001~003 | 1 |
| S3-03 | 착신 전환 정보 | History-Info, Diversion → 봇 start | `b2b`, `vbg` | VBG-028 | 0.5 |
| S3-04 | multipart SDP | 본문에서 SDP 꺼내기, 415 | `ua`, `syntax` | SDP-020·021 | 0.5 |
| S3-05 | G.722 코덱 | 부호기·복호기, 시험 | `media/g722.go` | COD-007·008 | 1.5 |
| S3-06 | G.722 통합 | SDP, 세션, 재표본화, 브리지 변환 | `sdp`, `media`, `b2b` | COD-009~011 | 1.5 |
| S3-07 | 봇 16 kHz | 규격 v0.4, `-bot-rate`, 봇 엔진 시험 도구 | `vbg`, `mediasrv`, `docs/vbgw-protocol.md` | VBG-029·030 | 1 |

## 3a. S4 — DTLS-SRTP (초안 2026-12-10)

**완료 기준**: 13.9의 U·V·L·T·B 항목이 자동 시험과 연결되고 DTL 접두어를 CI `reqcheck -prefix`에 켠다. OpenSSL 교차 확인(DTL-023)이 통과한다. 브라우저 랩(DTL-010, WSK-013, ICE-017)은 사용자 몫이다. 결정 D-57(12/10 확정). 일정이 밀리면 D-50대로 F7을 M7로 넘긴다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S4-01 | SDP | SAVPF 제안·응답, fingerprint, setup 역할, m= 하나 BUNDLE, rtcp-mux 요구, `-dtls` 정책(vbgw, echobot), re-INVITE 유지 판단 | `sdp`, `b2b`, `cmd/echobot` | DTL-001·003·016·017 | 1.5 |
| S4-02 | 레코드 계층 | 에포크, 시퀀스, 재생 창, AES-128-GCM 레코드 보호, 첫 바이트 다중화, 상한 | `dtls`(새), `media` | DTL-004·007·021 | 2 |
| S4-03 | 핸드셰이크 | 클라이언트·서버 상태 기계, 비행 재전송, 조각·재조립, HelloVerifyRequest 쿠키, ECDHE(X25519, P-256), ECDSA, Finished, 확장(use_srtp, EMS, renegotiation_info) | `dtls` | DTL-004·005·013·014 | 5 |
| S4-04 | 인증서와 키 | 자체 서명 인증서, 지문 대조, exporter로 SRTP 키, PRF 벡터 | `dtls`, `srtp` | DTL-002·006·008 | 1 |
| S4-05 | 미디어 통합 | 세션의 DTLS 상태, 완료 전 미디어 막기, 시간 제한, close_notify, mctl 지문·역할, 실패 알림과 BYE, 브리지 | `media`, `mediasrv`, `mctl`, `b2b` | DTL-009·011·012·015·018 | 2.5 |
| S4-06 | 운영·검증 | 지표, 퍼저(야간 CI), 벤치마크와 `sizing.md` | `dtls`, `obs`, CI | DTL-019·020·022 | 1 |
| S4-07 | 교차 확인 | OpenSSL 3 `s_server`·`s_client` 양쪽 역할, exporter 키 대조 스크립트 | `test/dtls` | DTL-023 | 1 |
| S4-08 | 키 갱신 | SDES 레그 키 수명 경고 때 새 키로 re-INVITE | `b2b`, `media` | SRT-026 | 1 |
| S4-09 | 브라우저 랩 준비 | `test/webrtc` 페이지 절차, 캡처 판정(평문 RTP 0), `field-test-m3.md` 장 | `test/webrtc`, `docs` | DTL-010, WSK-013, ICE-017 | 0.5 |
| 사용자 | 브라우저 랩 | Chrome(가능하면 Firefox)으로 echobot과 vbgw 봇에 걸기, 소리 확인 | Mac | DTL-010, WSK-013, ICE-017 | — |

공수 합계는 15.5일이다(`m6-plan.md` F7 15~20). 핸드셰이크(S4-03)가 가장 크고 위험하다. 순서는 S4-02 → 03 → 04 → 07(교차 확인으로 일찍 맞춰 본다) → 01 → 05 → 06 → 08 → 09다.

## 3b. S5 — 패키징과 팀용 문서 (초안 2026-12-10)

**완료 기준**: 13.10, 13.11의 U·L 항목이 자동 시험과 연결되고 PKG·DOC 접두어를 CI `reqcheck -prefix`에 켠다. 이미지 세 개가 빌드되고 예시 env로 스모크가 통과한다. DOC-001(팀원 빠른 시작)은 사용자 몫이다. 결정 D-58(12/10 확정).

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S5-01 | 버전 | `internal/buildinfo`, 네 실행 파일의 `-version`, `sipstack_build_info`, 시작 로그 | `internal/buildinfo`, `cmd/*` | PKG-001·002 | 0.5 |
| S5-02 | 이미지 | `deploy/docker/Dockerfile`(다단계, 대상 셋), OCI 라벨, `.dockerignore`, 재현 빌드 확인 | `deploy/docker` | PKG-003·004·010 | 0.5 |
| S5-03 | systemd | 단위 셋, 보안 옵션, env 예시, 설치 스크립트 | `deploy/systemd` | PKG-005·006 | 0.5 |
| S5-04 | 예시와 스모크 | `deploy/examples/` 여섯 묶음, 예시로 띄우는 스모크 | `deploy/examples`, `test/smoke` | PKG-007 | 0.5 |
| S5-05 | 릴리스 | 태그 워크플로(시험, 실행 파일 묶음, 이미지), 릴리스 노트 틀 | `.github/workflows/release.yml`, `docs/releases` | PKG-008·009 | 0.5 |
| S5-06 | 빠른 시작 | 컨테이너와 systemd 두 경로, 소프트폰 설정, 막힐 때 | `docs/quickstart.md` | DOC-001 | 0.5 |
| S5-07 | 런북·상호 운용 | 런북 한 권으로 합침, 장비별 안내 | `docs/runbook.md`, `docs/interop.md` | DOC-002·003 | 1 |
| S5-08 | 플래그표·README | `-h`에서 만든 표와 대조 시험, README | `docs/flags.md`, `README.md`, `test/flagdoc` | DOC-004·005 | 0.5 |
| 사용자 | 빠른 시작 실행 | 팀원 한 명이 새 서버에서 문서만 보고 호 한 통 | 서버 | DOC-001 | — |

공수 합계는 4.5일이다(`m6-plan.md` F8 3 + F9 2). 순서는 01 → 02 → 03 → 04 → 06 → 07 → 08 → 05다(릴리스 워크플로는 이미지와 노트가 정해진 뒤).

## 4. 진행 기록

| 날짜 | 작업 | 내용 | 커밋 |
| --- | --- | --- | --- |
| 12/04 | 계획 | `m6-plan.md`, `requirements/m6.md`, 이 문서. D-48~D-55 임시 적용 | |
| 12/04 | S1-01~03 | M5 P2 묶음 10건. ICE-018은 "무응답" 대신 "초당 5건 상한"으로 바꿨다(RFC 8489 §9.1.3의 오류 응답을 지키면서 폭주 대비) | |
| 12/04 | S2 | FreeSWITCH 랩 모드(`LAB_FS=1`: compose, `freeswitch.xml`, 등록·TLS·SRTP 번호, `finish-fs.sh`, `analyze_fs.py`(합성 캡처로 PASS 확인)), `field-test-m3.md` 20장, `docs/interop.md`, `freeswitch` 프로파일. 랩 실행은 사용자 몫 | |
| 12/04 | S1-04~08 | 런타임 지표(`internal/rtmetrics`), sipsim `-calls`·`-rtp`·`-every`, `tools/soak`(scrape·analyze·sample), 실측(`sizing.md` M6), `vbgw -max-calls` 기본 500(PRF-003), `docs/soak.md`, 짧은 소크 연습 통과 | |
| 12/04 | S3 | 3xx 다시 걸기(q 순서, 3회, 루프·sips 낮춤 거부), Q.850 원인(Reason 파서 → CDR `q850`, 봇 `end.q850`), 착신 전환 정보(Diversion 마지막, 없으면 History-Info → 봇 `start.diverted_from`·`diversion_reason`), multipart/mixed SDP와 415 `Accept`, G.722 부호기·복호기(왕복 SNR: 1 kHz 30 dB 이상, 6 kHz 20 dB 이상), 2:1 재표본화(63탭), 세션·브리지 G.722, 트렁크가 `G722`를 적을 때만 제안, `vbgw-media -bot-rate 16000`, 봇 규격 v0.4. COD-008(ITU 벡터)은 벡터를 받을 때까지 -skip | |
| 12/09 | 결정, 랩 | D-49~D-55 확정(D-53: Mac에서 먼저, Linux 서버가 생기면 다시). FreeSWITCH 랩 첫 실행(사용자 Mac, 실행 5회): IOP-001~003 닫음, `-skip`에서 뺌. 랩 고침: 셸 스크립트 실행 권한, FreeSWITCH 등록 도메인·소프트폰 NAT·`autonat:`, 7400 레그 SRTP. `interop.md` FreeSWITCH 열, `field-test-m3.md` 20장 막힐 때 | |
| 12/09 | 랩 | `LAB_SECURE=1`(Asterisk 23.5): TLS-026, SRT-025 닫음. 틀린 SAN 인증서는 양쪽 모두 거부. 결함 수정: `sip:...;transport=tls` 대상을 `-prefer-tls` 없이 버림(TLS-019, `TestLocateTLS` 보강, 변이 확인). 7090 에코 경로의 DTMF 패킷 폭주는 HANDOFF에 남김 | `9e2eceb` |
| 12/09 | 랩 | `LAB_M5=1`(Asterisk 23.5): OUT-009, CMP-008 닫음. 판정 스크립트 `analyze_m5.py` 고침: 등록 Contact는 Request-URI host:port로 세고(Asterisk가 사용자부를 번호로 바꿈), Remote-Party-ID는 A 레그에 PAI가 있을 때만 요구 | |
| 12/09 | 랩 | `LAB_PROXY=1 LAB_HIDE=1`: SBC-028 닫음(은닉은 사용자 호, 트렁크 상한 503은 Asterisk에서 건 호로 확인) | |
| 12/09 | 랩 | `LAB_SBC=1`(Kamailio 5.6.3 + rtpengine 10.5.3): IOP-004 닫음, `summary.txt` 22항목 PASS, 우리 BYE는 SBC Route로 감 | |
| 12/09 | 랩 | `LAB_FS=1 LAB_FS_CONTACT=sips`: D-47 `sips:` 형식 확인(Contact `<sips:vbgw@...:5091>`, BYE가 TLS로 옴). 이로써 M5 랩 항목(G-00) 모두 닫음 | |
| 12/09 | 교차 확인 | BTL-010 닫음: `run_interop.sh`에 `BOT_TLS=1`(시험 CA, 클라이언트 인증서 요구), websockets·grpcio 봇 서버에 TLS 옵션, 판정에 TLS 줄. 봇 규격 기대값 0.3을 0.4로(평문 판이 M6 S3 뒤 FAIL 1이었다) | |
| 12/09 | 교차 확인 | 브라우저(Chrome 헤드리스, JsSIP): echobot·vbgw 모두 488. 브라우저는 `UDP/TLS/RTP/SAVPF`로만 제안. D-56으로 WSK-013·ICE-017을 S4로. 488 원인 문구를 `sdp.ProtoError`로 고침, 시험 페이지의 JsSIP 주소(404) 고침 | |
| 12/10 | 정리 | 등록 재시도(REG-018): Retry-After는 계산한 대기를 늘리기만 한다(짧은 503 Retry-After가 지수 대기를 없애던 것), comment가 붙은 Retry-After를 읽음, 하루를 넘으면 버리지 않고 하루로. `TestRegisterRetryAfterShort`, `TestRetryAfterValue`(변이 확인). 랩의 5분 대기는 FreeSWITCH의 `Retry-After: 300` | |
| 12/10 | 랩 | `LAB_FS=1`: FreeSWITCH healthcheck(`is ready`, TLS 프로필 RUNNING)를 두고 vbgw는 healthy 뒤에 뜬다. 두 번 올려 첫 REGISTER가 바로 등록됨(전에는 6번 중 5번 503 Retry-After 300) | |
| 12/10 | 정리 | `TestTCP_PerSourceLimit`: 127.0.0.2가 없는 호스트(macOS)에서는 다른 출발지 단계만 건너뛰고 출발지별 상한은 그대로 본다. Mac `go test -race ./...` 34/34, Linux 컨테이너에서 건너뛰지 않는 경로도 통과 | |
| 12/10 | 소크 | 1시간 짧은 소크(Mac, 350호, 5 CPS, `soak.md` 6장): 호 10,500 성공, SOK-003·005·006 통과, SOK-004 힙 기울기 vbgw 4.99 %/시간·vbgw-media 1.03 %/시간으로 넘음(부하 뒤 힙은 풀림). `test/perf/soakwatch.sh`. M5 게이트 통과(`m5-gate.md`, 사용자 승인) | |
| 12/10 | S4 계획 | `requirements/m6.md` 13.9(DTL-001~023, M5 12.9에서 옮김), 이 문서 3a장, D-57(같은 날 사용자 확정) | |
| 12/10 | S4-02~04, 07 | `dtls` 패키지: DTLS 1.2(ECDHE-ECDSA-AES128-GCM, X25519·P-256), 양쪽 역할, 비행 재전송, 조각·재조립과 상한, HelloVerifyRequest 쿠키, use_srtp, EMS, 재협상 거부, close_notify, 재생 창, exporter 키. OpenSSL 3 `s_server`·`s_client`와 양쪽 역할 교차 확인(키 일치, 변이 확인), TLS 1.2 PRF 벡터, 퍼저 3개 야간 CI | `cd00e42` |
| 12/10 | S4-05 | 미디어 세션 DTLS(경로 확정 뒤 시작, 완료 전 미디어 막음, 시간 제한, 동시 핸드셰이크 상한), mctl 지문·역할·`dtls_failed`, `vbgw-media -dtls-timeout`·`-dtls-max-handshakes`, 지표 `vbgw_media_dtls_*` | `985d1cf` |
| 12/10 | S4-01, 05 | SDP SAVPF 응답(Chrome 159 실제 제안으로 시험), b2b DTLS 레그와 실패 BYE(Reason 488, CDR media_lost), `vbgw -dtls`, echobot `-dtls`와 ICE-lite | `9cc903d` |
| 12/10 | S4-06, 08 | SRT-026 SDES 키 갱신 re-INVITE, DTL-022(동시 100개 0.02초, 한 쌍 0.35 ms, `sizing.md` M6 DTLS 절), CI reqcheck에 DTL(DTL-010만 -skip), 866/887 | `b98327b` |
| 12/10 | S4-09 | 헤드리스 Chrome → echobot WSS 호: ICE와 DTLS 완료(`test/webrtc/README.md`). 소리·캡처·vbgw 경로는 사용자 랩 | |
| 12/10 | S4 마무리, S5 계획 | `sizing.md` M6 DTLS 비용(한 쌍 0.35 ms, 벤치마크가 인증서를 다시 만들던 것 고침). PR #14 merge(`44a394d`). `requirements/m6.md` 13.10·13.11(PKG-001~010, DOC-001~005), 이 문서 3b장, D-58(같은 날 사용자 확정) | |
| 12/10 | S5-01~03 | `internal/buildinfo`(`-version`, `sipstack_build_info`, 시작 로그), 이미지 셋(distroless nonroot, 16~18 MB, 재현 빌드, CI `images` 작업), systemd 단위·env·`install.sh`(Debian 12 systemd 컨테이너에서 호 3통과 CDR, 보안 점수 1.4). main lint 수정(PR #14가 CI 전에 merge됨) | `634ee7e`, `34d986f`, `92a8377`, `2ea8189` |
| 12/10 | S5-04, 06, 07 | 예시 여섯 묶음과 스모크(20 PASS, CI 단계), `quickstart.md`, `runbook.md`(운영 문서 둘은 런북을 가리킴) | `a316b3a` |
| 12/10 | S5-05, 07, 08 | 릴리스 워크플로(태그 실행은 `v0.6.0`에서), 노트 틀, `interop.md` 4장, `flags.md`(`-h`에서 생성, `test/flagdoc` 대조), README. CI reqcheck에 PKG·DOC(DOC-001만 -skip). 세션 도구 연결이 자주 끊겨 커밋이 묶였다 | |
| 12/10 | 브라우저 랩, DOC-001 준비 | DTL-010·WSK-013·ICE-017 닫음(PR #17). b2b 시험 포트 재시도(PR #18). `test/quickstart/dryrun.sh`와 `quickstart-record.md`(PR #19) | |
| 12/11 | 검수(G-01) | 다섯 관점 검수, `review-m6.md`. P0 1, P1 6, 값싼 P2 고침(PR #20) | `af9d18f` |
| 12/11 | 검수 마무리 | 남은 P2, R13(D-59 등록 대기 `base × 2^n`), CI·릴리스 워크플로 SHA 고정, 릴리스 노트 `releases/v0.6.0.md`, DOC-001 닫음(D-61)(PR #21) | `a289fb1` |
| 12/11 | 소크, 동결 | 6시간 소크 시작(D-60, main `a289fb1`). 범위 동결(D-63), 다음 프로젝트 방향(D-64), 고도화 계획 초안 `stack-roadmap.md`, 팀 공유본 `docs/confluence/` | |
