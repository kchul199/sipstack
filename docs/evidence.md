# 시험 태그 대신 증빙으로 닫은 요구사항

`test/reqcheck -evidence docs/evidence.md`가 읽는다. 랩·실장비 증빙(`field-test-m3.md`, 증빙 폴더의 `summary.txt`)이나 문서 검토로 닫은 항목이다. 단위 시험 태그가 있으면 그쪽이 우선이다.

| ID | 증빙 | 날짜 |
| --- | --- | --- |
| PAI-007 | 랩 직접 연결 20261201-160039: 트렁크 INVITE의 PAI를 발신번호로 읽음(PAI 1호) | 12/01 |
| RSV-022 | 랩 DNS 20261201-175328: 이름으로 찾아 첫 SRV 대상 실패 뒤 두 번째로 넘겨 호 성립 | 12/01 |
| B2B-020 | 랩 VBGW 20261202-101859, -103121: 자동 상담사 브리지, 486 전달, CANCEL 전파, 양쪽 끊기 (D-34) | 12/02 |
| RFR-022 | 랩 20261202-123512, -124103, -133909: 주의 깊은 전환(REFER+Replaces 202, NOTIFY 200), REFER 전환 | 12/02 |
| VBG-027 | 랩 봇 20261202-123512(WS 32/32), -124103(gRPC), -133909(grpcio 22/22) | 12/02 |
| VBG-025 | 교차 확인 `run_grpcio.sh` 14/14(grpcio 1.86.0), `run_ws.sh` 14/14(websockets 15.0.1) | 12/02 |
| PRX-025 | 랩 proxy 20261202-151752: 29 PASS, CHECK 1(장비 한계) | 12/02 |
| FRK-012 | 같은 실행: 병렬과 한쪽 CANCEL, 직렬, Timer C 10초 | 12/02 |
| HAA-007 | 랩 HA 20261202-152728: 드레인 뒤 새 호 4/4 다른 노드 | 12/02 |
| HAA-008 | 문서 `operations-vbgw.md`(드레인·재시작·앞단 구성·잃는 것) | 12/02 |
| ANC-014 | 랩 VBGW 20261202-171425: 상담사 브리지 녹취 2개, 사용자가 들어 확인(왼쪽 고객, 오른쪽 상담사) | 12/02 |
| CDR-013 | CI 스모크 `vbgw_bot.py`(WS·gRPC 두 실행): 실행마다 CDR 1줄, 원인 caller_bye·bot_hangup, 번호 가림, 미디어 품질 채움 | 12/03 |
| PRF-002 | 문서 `sizing.md` "M6: 호당 실측"(측정 환경·표·해석, `test/perf/measure.sh` 결과 50·100·200·400호) | 12/04 |
| IOP-005 | 문서 `docs/interop.md`(장비 × 기능 표, 근거 증빙과 랩 장) | 12/04 |
| CMP-010 | 문서 `operations-vbgw.md` 1-3장(내장 프로파일 세 개, 새 장비 프로파일 작성법), `docs/interop.md` 2장 | 12/04 |
| IOP-001 | 랩 FreeSWITCH 1.11.3 20261209-112606: 7100 봇 호 200, 양방향 RTP, BYE, 봇 호에서 9로 7090 브리지. 20261209-130601: 7000 상담사 브리지 양방향 RTP, 사용자가 들어 확인 | 12/09 |
| IOP-002 | 같은 랩 20261209-130601: vbgw REGISTER 401 뒤 200, 등록 Contact로 온 7300 호 200(24초 통화)과 BYE | 12/09 |
| TLS-026 | 랩 Asterisk 23.5 TLS 20261209-133805(커밋 `9e2eceb`): 7090·7000·7100 세 호, PBX↔vbgw 평문 SIP 0, TLS 핸드셰이크 7·데이터 69. SAN이 틀린 인증서: -134921 PBX 인증서(SAN 172.29.77.99) → vbgw가 B 레그 TLS를 거부(`sip_tls_handshake_failed_total{reason="name"}` 1, 평문 송신 0), -135013 vbgw 인증서 → Asterisk가 거부(`server identity does not match`) | 12/09 |
| SRT-025 | 같은 랩 20261209-133805: PBX↔미디어 RTP는 182바이트 SRTP 15,177개, 평문 172바이트 0개. 세 호 모두 양방향 흐름(7090·7000은 A·B 레그 네 방향) | 12/09 |
| OUT-009 | 랩 Asterisk 23.5 등록 20261209-140119: vbgw가 고정 contact 없는 aor에 REGISTER(200 67번), PBX가 등록 주소로 새 INVITE 5개(7090·7000·7100), `flap.sh`로 90초 떼자 갱신 3번 실패 뒤 다시 등록, 그 뒤 7090 호 200. Asterisk가 Outbound를 광고하지 않아 Outbound 없이 등록(`vbgw_registration_outbound 0`). 판정은 고친 `analyze_m5.py`로 다시 냄(처음 요약은 `summary.orig.txt`) | 12/09 |
| CMP-008 | 같은 실행: 트렁크 프로파일 `asterisk`로 B 레그 INVITE 4개 모두 100rel, Session-Expires 1800, ulaw 먼저. Remote-Party-ID는 PAI가 온 호 3개에 있고 PAI 없는 시험 호 1개에는 없음(받은 PAI로만 만든다, 게이트 R4) | 12/09 |
| SBC-028 | 랩 proxy 은닉 모드 20261209-150819: proxy → echobot 메시지 59개, Via·Record-Route·Route·장비 이름 헤더에 PBX 주소 0, 요청의 Via 1개(7000 세 호). 20261209-153246: 7203이 울리는 동안 온 7000 INVITE를 503(Retry-After)으로 거부, 7203은 Timer C 10초 뒤 487 | 12/09 |
| IOP-004 | 랩 SBC 20261209-153927(커밋 `c1ebeae`, Asterisk 23.5 → Kamailio 5.6.3 + rtpengine 10.5.3 → echobot): `summary.txt` 22항목 모두 PASS(톤, 에코 99 %, DTMF 4/4, hold re-INVITE 2, 세션 타이머 갱신, 손실 0 %, RTP 출발 주소가 SDP와 같음). 1차 호 2분 27초, 전화기가 끊음. 2차 호는 echobot을 멈춰 우리가 끊음: BYE의 `Route: <sip:172.29.77.30;lr=on;...>`, 200 OK(echobot 로그) | 12/09 |
| BTL-010 | 교차 확인 12/09(사용자 Mac, 커밋 `10bcc7b`): `BOT_TLS=1 ./run_ws.sh` 15/15(websockets 15.0.1, TLSv1.3), `BOT_TLS=1 ./run_grpcio.sh` 15/15(grpcio 1.86.0, grpcs). 두 서버 모두 시험 CA의 클라이언트 인증서를 요구했고 세션마다 받았다(`-bot-ca`, `-bot-cert`). 토큰, start v0.4 해석, 브리지 전환, 봇 종료 | 12/09 |
| IOP-003 | 같은 랩 20261209-124225: 7400 TLS 5091 레코드, SRTP 흐름 1·평문 0, Contact `;transport=tls`(기본). FreeSWITCH의 BYE가 TLS로 옴(UDP 캡처에 이 호의 SIP 0건, vbgw 로그에 BYE) | 12/09 |
| PKG-003 | 이미지 검토 12/10(사용자 Mac Docker 29.10.1): `deploy/docker/Dockerfile` 다단계, distroless static nonroot, 사용자 65532:65532, `/bin/sh` 없음(실행 실패), `docker run --rm sipstack-<이름> -version` 세 이미지 모두 종료 0. CI `images` 작업이 같은 확인을 PR마다 한다 | 12/10 |
| PKG-004 | 같은 빌드: OCI 라벨 source, version, revision, created, licenses(`NOASSERTION`, 라이선스 미정), title. 크기 vbgw 18.1 MB, vbgw-media 16.3 MB, sipproxy 16.5 MB(기준 30 MB) | 12/10 |
| PKG-005 | 검토와 실행 12/10: Debian 12 컨테이너(systemd 252, 사용자 Mac Docker)에 `deploy/systemd/install.sh`로 설치, `systemd-analyze verify` 세 단위 오류 0, `systemctl enable --now vbgw-media vbgw` 뒤 두 프로세스가 `sipstack` 사용자로 뜨고 `/readyz` ready, sipsim 호 3개 성공(`rtp_silent` 0)과 `/var/lib/sipstack/cdr/cdr.jsonl` 기록, env 파일 0600 root. 함께 내리면 vbgw가 먼저 멈춤(`stop vbgw vbgw-media`; 이름 순서대로 작업이 들어가므로 반대 순서로 적으면 미디어가 먼저 멈춘다, 단위 주석) | 12/10 |
| PKG-006 | 같은 컨테이너: `systemd-analyze security` 세 단위 모두 노출 1.4(OK). 시스템 호출 필터 위반은 EPERM으로 돌려주며, 호를 건 뒤 저널에 EPERM·panic 0 | 12/10 |
| PKG-007 | 스모크 `test/smoke/examples.py`(CI 단계 "example bundles smoke"): `deploy/examples`의 여섯 묶음(bot, agent, register, tls-srtp, browser, sbc)을 env 파일 그대로(주소·경로·포트만 이 호스트로) 띄워 vbgw-media·vbgw `/readyz` 200, register는 `/healthz` 200과 `/readyz` 503 `registration pbx`, bot은 RTP 호 2통 성공. 12/10 사용자 Mac에서 20개 PASS | 12/10 |
| PKG-008 | 검토 12/10: `.github/workflows/release.yml`(태그 `v*.*.*`: 노트 확인, vet·gofmt·race 시험, linux amd64·arm64 묶음과 `sha256sums.txt`, buildx 다중 아키텍처 이미지 GHCR push, `gh release create --verify-tag`). 실제 태그 실행은 첫 릴리스 `v0.6.0`(M6 게이트 뒤)에서 확인한다 | 12/10 |
| PKG-009 | 문서 `docs/releases/README.md`(노트 틀: 바뀐 동작, 새 플래그, 올리는 순서, 되돌리는 법, 닫은 요구사항, 알려진 한계, 받기). 노트가 없으면 릴리스 작업이 실패한다 | 12/10 |
| DOC-002 | 문서 `docs/interop.md` 3·4장: Asterisk, FreeSWITCH, Kamailio + rtpengine, 브라우저별 설정과 알려진 차이, 새 장비 절차. 랩 설정 파일과 대조 | 12/10 |
| DOC-003 | 문서 `docs/runbook.md`: 시작·종료 순서, 드레인과 롤링 교체, 장애 16가지의 확인 지표와 조치, 경보 제안, 키·토큰·인증서 교체, 로그 읽기. `operations-vbgw.md`, `operations-faults.md`는 런북을 가리킨다 | 12/10 |
| DOC-005 | 문서 `README.md`: 시작 표(빠른 시작, 런북, 플래그, 연동, 용량, 봇 규격), 설치 방법, 범위와 범위 밖 | 12/10 |
| DTL-010 | 브라우저 랩 12/10(사용자 Mac, Chrome, `test/webrtc/lab.sh`, main `c5974d9`): echobot(WSS 5295)과 vbgw 봇 경로(WSS 5296, `-ice -dtls accept`)에 한 통 이상씩, 두 경로 모두 사용자가 내 목소리가 되돌아오는 것을 들어 확인. RTP 포트 캡처(`lab.sh judge`): SRTP 182바이트 7,278, STUN 134, DTLS 16, RTCP 27, 평문 RTP 0. vbgw CDR 두 줄 모두 `srtp: true`, 손실 0 % | 12/10 |
| WSK-013 | 같은 랩: 브라우저(JsSIP)에서 wss로 echobot과 vbgw 봇에 INVITE, 200, ACK(페이지 로그 `confirmed`), Hang up으로 BYE(vbgw CDR `caller_bye`, 30.7초). 탭을 닫아 BYE 없이 끝난 호는 30초 무음 뒤 vbgw가 정리(CDR `media_lost`, 82.8초) | 12/10 |
| ICE-017 | 같은 랩: 페이지 로그 `ice connected`와 `peer connection connected`(DTLS 완료) 두 경로 모두, 캡처의 STUN 점검 134개 | 12/10 |
| DOC-001 | 사용자 판단으로 닫음(D-61, 12/11). 팀원 실행 기록은 없다. 근거: 새 Debian 12 systemd 컨테이너에서 `quickstart.md` 2~4장 명령을 그대로 따른 시험 실행 `test/quickstart/dryrun.sh`(12/10 12/12, 12/11 15/15, 컨테이너 안 23초). 소프트폰 소리 확인과 사람이 읽는 시간은 확인하지 않았다. 팀원이 해 보면 `quickstart-record.md`에 적는다 | 12/11 |
