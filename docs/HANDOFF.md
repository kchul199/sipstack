# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-11, Claude(사용자 Mac 세션). M6 에이전트 검수 끝, P0 1건·P1 6건 고침(브랜치 `m6-review`)

## 지금 상태

- **12/11 범위 동결(D-63)**: 새 기능은 하지 않는다. 남은 일: 6시간 소크 판정(main `a289fb1`, 11:07~17:07 KST, 결과 `/tmp/soak-6h-20261211/`) → 소크 결함 수정 → SOK-003~007 증빙과 CI `-skip` 정리 → `m6-gate.md` → 사용자 확인 뒤 `v0.6.0` 태그. 다음 프로젝트의 입력: 주 목표는 범용 SIP 스택(솔루션 개발자가 고치지 않고 쓰는 라이브러리). 모듈 경로 `sipstack`과 `cmd/`의 `internal` 의존 때문에 지금은 밖에서 import할 수 없다. 다음 프로젝트 방향은 D-64(사내·협력사 전용, Go import 먼저, VBGW 별도 저장소, v0.6.0은 지금대로). 고도화 계획 초안 `docs/stack-roadmap.md`(v0.7 import, v0.8 VBGW 분리, v0.9 확장 지점·API 안정성, v1.0 고정), 9장 결정 O1~O6 사용자 검토 대기.
- **12/11 M6 에이전트 검수(G-01)**: 다섯 관점(보안, RFC 두 번, 기능, 운영, 설계는 직접)을 `docs/review-m6.md`로 합쳤다. P0 1건(DTLS 레그에 RTP/AVP 재제안), P1 6건. **모두 `m6-review`에서 고쳤다**(커밋 `af9d18f`, 회귀 시험과 변이 확인, `review-m6.md` 7장). 값싼 P2(V3, V5, V6, V8, D4, D2, D5, S3, R12)도 같은 브랜치에서 고쳤다(`review-m6.md` 7.1). 12/11 남은 P2와 R13(D-59)도 고쳤다(`review-m6.md` 7.2). DOC-001은 D-61로 닫았다. 소크는 6시간으로 판정한다(D-60). 릴리스 노트 `docs/releases/v0.6.0.md`를 썼다. 다음: PR #20 merge(사용자) → merge된 main으로 6시간 소크(SOK-003~007, SOK-007은 `go test ./auth -run TestServerTimingSimilar -v`를 부하 중에 돌려 값을 기록) → `m6-gate.md` → 사용자 확인 뒤 `v0.6.0` 태그(태그 커밋이 main에 있어야 릴리스가 돈다). D-62(multipart handling) 사용자 확인 대기.
- 마일스톤: **M6 S1~S4 main에 merge됨**(S4는 PR #14, merge 커밋 `44a394d`). **S5(패키징·문서)는 `m6-s5`에서 끝났고 PR #15로 열려 있다.** 남은 것은 브라우저 랩, 팀원 빠른 시작, 24시간 소크, M6 게이트.
- 브랜치: `m6-s5`(main `44a394d`에서 땀). PR #15에는 main lint 수정(`634ee7e`)도 들어 있다. PR #14가 CI 전에 merge되어 main의 lint는 PR #15가 merge될 때까지 빨간색이다.
- 확인 상태(12/04, `m6-s1`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과, 문장 커버리지 88.8 %.
  - 스모크 15개 통과(`vbgw_config.py`에 `-bot-rate` 잘못된 값 검사 추가).
  - `reqcheck -strict` 833/864(RSN 접두어를 켬, 열린 31건은 아래).
- 결정: D-48~D-55 모두 확정(D-49~D-55는 12/09, 임시 적용안 그대로). D-51의 상용 장비 이름은 아직 없다. D-53은 Mac에서 먼저 돌리고 Linux 서버가 생기면 다시 돌린다. 12/10: 1시간 짧은 소크는 지금, 24시간 소크는 프로젝트 완료 직전(S5 뒤 M6 게이트 직전).
- 12/09 브랜치 `m6-s4`(main `3c53b60`에서 땀): 결정 확정, 랩 스크립트 실행 권한, FreeSWITCH 랩 설정 고침, IOP-001~003, TLS-026, SRT-025, OUT-009, CMP-008, SBC-028, IOP-004, BTL-010 닫음(`reqcheck -strict` 843/864). `analyze_m5.py`가 Asterisk의 Request-URI(`sip:7090@<등록 주소>`)를 등록 Contact로 세지 못하던 것을 고쳤다. TLS 랩에서 찾은 결함을 고쳤다: `sip:...;transport=tls` 대상을 `-prefer-tls` 없이는 버려 B 레그가 500으로 실패했다(TLS-019, `ua/uac_locate.go`). 사용자 Mac에서 `go test -race ./...` 34개 패키지 모두 통과(12/10, `TestTCP_PerSourceLimit`은 127.0.0.2가 없으면 다른 출발지 단계만 건너뛴다).

## 이번에 한 일 (M6 S1~S3, 12/04)

요구사항은 `requirements/m6.md` 13장, 작업 목록과 기록은 `m6-sprints.md`.

- **S1 F0 (M5 P2 10건)**: ICE 오류 응답 초당 5건 상한, 관리 API TLS는 AEAD만, 감사 로그 수준, 등록 이름 중복 방지와 드레인 시작 때 등록 해제, SBC 다시 읽기 지표와 빈 규칙 거부, CDR 훅 4xx와 진행 중 건수, vbgw 의존 허용 목록.
- **S1 F1·F2 (소크, 성능)**:
  - 런타임 지표 `internal/rtmetrics`(goroutine, 힙, GC, 열린 fd).
  - sipsim `-calls`·`-rtp`·`-every`, `tools/soak`(scrape, analyze, sample).
  - 실측: 2코어 VM에서 호당 CPU 약 0.21~0.39 %, 메모리 100~140 KB(`sizing.md` M6).
  - `vbgw -max-calls` 기본값 500(PRF-003).
- **S2 (상호 운용)**: FreeSWITCH 랩 모드(`LAB_FS=1`), `analyze_fs.py`, `docs/interop.md`, `freeswitch` 프로파일. **Docker 없이 만들었다**(합성 캡처로만 확인).
- **S3 (연동 기능과 G.722)**:
  - UAC 3xx: Contact를 q 순서로 최대 3번 다시 건다. 루프와 sips→sip 낮춤은 거부한다.
  - Q.850: `Reason: Q.850;cause=N`을 CDR `q850`과 봇 `end.q850`에 싣는다.
  - 착신 전환: `Diversion` 마지막 항목, 없으면 `History-Info`를 봇 `start.diverted_from`·`diversion_reason`으로 준다.
  - multipart/mixed 본문(SIP-I)에서 SDP를 꺼낸다. 없거나 깨졌으면 415와 `Accept: application/sdp`.
  - G.722 부호기·복호기(`media/g722.go`), 2:1 재표본화(`media/resample.go`), 세션의 G.722 레그, 브리지 G.722↔G.711 변환.
  - G.722는 트렁크 `codecs`에 `G722`가 있을 때만 제안한다.
  - `vbgw-media -bot-rate 16000`, 봇 규격 v0.4(`vbgw-protocol.md`, `vbgw.proto`).

## 다음 할 일 (순서대로)

1. ~~사용자: D-49~D-55 확인~~ 12/09 확정.
2. **랩(사용자, Mac Docker)**: 결과 `summary.txt`를 받아 `docs/evidence.md`로 닫는다.
   - ~~`LAB_FS=1 ./up.sh`: IOP-001~003~~ 12/09 닫음. ~~`LAB_FS=1 LAB_FS_CONTACT=sips`~~ 12/09 D-47 `sips:` 형식 확인(`decisions.md` D-47 결과).
   - ~~SBC 랩 다시: IOP-004~~ 12/09 닫음.
   - M5에서 이월: ~~`LAB_SECURE=1`(TLS-026, SRT-025)~~ 12/09 닫음, ~~`LAB_M5=1`(CMP-008, OUT-009)~~ 12/09 닫음, ~~`LAB_PROXY=1 LAB_HIDE=1`(SBC-028)~~ 12/09 닫음, Mac 교차 확인: ~~BTL-010~~ 12/09 닫음(`run_interop.sh`에 `BOT_TLS=1`을 더함). WSK-013, ICE-017은 D-56으로 M6 S4(브라우저가 DTLS-SRTP로만 제안해 지금은 488).
   - **M5 게이트 판정(G-02)**: 12/10 `m5-gate.md`를 썼다. 기준 9개 중 8개 충족, 기준 7(브라우저)은 D-56으로 M6 S4. Claude 판정 조건부 통과, 12/10 사용자 승인(M5 게이트 통과).
   - 가능하면 FreeSWITCH 랩에서 G.722 트렁크(`codecs`에 `G722`)로 한 통 걸어 본다.
3. **소크(D-53, 12/10 일정)**: 1시간 짧은 소크(Mac, `docs/soak.md` 6장). 12/10 실행함(`soak.md` 6장): 호 10,500개 모두 성공, `rtp_silent` 0, 고루틴·fd 증가 0, 부하 뒤 호·포트 0. **SOK-004 힙 기울기는 vbgw 4.99 %/시간, vbgw-media 1.03 %/시간으로 기준(1 %)을 넘었다.** 부하가 끝나면 힙이 풀리고 vbgw 최댓값은 포화하는 모양이지만, 12/10 힙 프로파일로 조사했다(`soak.md` 6.1): 10~30분 프로파일 합계가 평평하고 꾸준히 늘어나는 할당 위치가 없다. 누적 누수는 보이지 않으며, map이 최고 동시값까지 자라는 포화로 본다. 24시간 판정에서 다시 넘으면 `MemProfileRate=1`로 본다(`go build -tags soakprof`, `VBGW_HEAPPROF_DIR`). 돌고 있는 소크는 `test/perf/soakwatch.sh <OUT>`로 본다. 24시간 소크는 프로젝트 완료 직전에 마지막 코드로 돌려 SOK-003~007을 닫는다(Mac, Linux 서버가 있으면 거기서도).
4. **볼 것**: `LAB_SECURE` 7090 호(Asterisk Echo를 거쳐 돌아오는 경로)에서 키 한 번에 RFC 4733 패킷이 약 1초 동안 초당 약 1,500개 돌았다(`evidence/20261209-133805`, 26바이트 SRTP, 이벤트 2개). Asterisk가 vbgw A 레그에서 받은 DTMF를 1 ms 안에 같은 레그로 다시 보내고, vbgw-media는 그대로 중계했다. 원인이 Asterisk 설정인지 정하고, 미디어 중계에 DTMF 속도 상한이 필요한지 본다.
   SBC 랩(`evidence/20261209-153927`) 2차 호가 시작될 때 echobot 송신 큐가 프레임 1,104개를 버렸다(`tx_dropped`). 통화 시작 때 받은 RTP가 몰린 것으로 보이며 판정은 모두 PASS였다. 다시 나오면 몰린 쪽(소프트폰, rtpengine)을 캡처로 본다.
5. **정리할 것**: 12/10 등록 재시도를 고쳤다(`ua/register.go`, REG-018). Retry-After는 계산한 대기를 늘리기만 하고, comment가 붙은 값과 하루를 넘는 값도 읽는다. FreeSWITCH 랩의 첫 등록 5분 대기는 결함이 아니다. FreeSWITCH가 기동 중에 `503 Maximum Calls In Progress`와 `Retry-After: 300`으로 답했고 vbgw는 그대로 따랐다(캡처 `-112606`, `-124225`, `-130601`). 12/10 랩도 고쳤다: vbgw는 FreeSWITCH가 준비된 뒤 뜬다(`docker-compose.fs.yml` healthcheck, 두 번 올려 첫 REGISTER가 바로 200). macOS에서 `TestTCP_PerSourceLimit`을 건너뛰거나 고친다.
6. **COD-008**: ITU-T G.722 시험 벡터를 구하면 비트 단위로 맞춘다. 지금은 왕복 SNR로만 확인했다.
8. **M6 S5 (패키징·문서)**: 12/10 끝(`m6-sprints.md` 4장 12/10 행, PR #15). `-version`과 `sipstack_build_info`, 이미지 셋(`deploy/docker`), systemd 단위(`deploy/systemd`, Debian 12 컨테이너에서 실행 확인), 예시 여섯 묶음과 스모크(`deploy/examples`, `test/smoke/examples.py`), 릴리스 워크플로(`.github/workflows/release.yml`, 아직 태그 실행 없음), 문서 `quickstart.md`·`runbook.md`·`flags.md`(`-h`에서 생성, `test/flagdoc`)·`interop.md` 4장·README. CI reqcheck에 PKG·DOC. **남은 것**: DOC-001(팀원 한 명이 새 서버에서 `quickstart.md`만 보고 호 한 통, 걸린 시간과 막힌 곳 기록), 이미지 라이선스 라벨(저장소 라이선스 미정, `NOASSERTION`).
9. **M6 게이트 준비**: ~~브라우저 랩~~ 12/10 닫음. DOC-001, ~~에이전트 검수 다섯 관점~~ 12/11 끝(P0·P1 고침, P2 남음), 그다음 마지막 코드로 24시간 소크(3번), `m6-gate.md`, 첫 릴리스 `v0.6.0`(노트 `docs/releases/v0.6.0.md`를 쓰고 태그).
7. **M6 S4 (DTLS-SRTP)**: 12/10 요구사항(`requirements/m6.md` 13.9)과 작업표(`m6-sprints.md` 3a장)를 썼다. D-57 확정(12/10). **12/10 S4 코드 끝**(`m6-sprints.md` 4장 12/10 행): `dtls` 패키지, 미디어·mctl·SDP·b2b·vbgw·echobot 통합, SRT-026, OpenSSL 교차 확인, CI reqcheck에 DTL(866/887). 헤드리스 Chrome → echobot은 ICE·DTLS 완료까지 확인했다. **12/10 브라우저 랩으로 DTL-010·WSK-013·ICE-017 닫음**(`test/webrtc/lab.sh`, 두 경로 소리 확인, 캡처 평문 RTP 0, `evidence.md`). golangci-lint는 이 Mac에 없어 CI에서 확인한다. 그다음 S5(패키징·문서).

## 막힌 것

- 클라우드 세션에는 Docker가 없다. 사용자 Mac 세션에는 Docker가 있어 Claude가 랩을 올리고 내린다. 통화는 사용자가 소프트폰(1001 Linphone, 1002 Zoiper)으로 건다.
- libsrtp 참조 구현(pip 패키지)을 설치할 수 없었다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.
- G.722 ITU 시험 벡터가 이 환경에 없다(COD-008).

## 사용자 결정 대기

- 저장소 라이선스: 이미지 OCI 라벨 `licenses`가 지금 `NOASSERTION`이다(PKG-004).
- 자동 merge: PR #14는 CI가 끝나기 전에 `kchul199` 계정으로 merge됐다. 자동 merge를 쓰는지, CI 통과를 merge 조건(branch protection)으로 걸지 정한다.
- D-51: 팀이 붙일 상용 교환기·SBC 이름(오면 F4 프로파일을 문서로 만든다).
- D-62: multipart에서 `handling` 파라미터가 없는 부분을 optional로 보는 임시 적용을 확정할지.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| SOK-003~007 | 24시간 소크, 프로젝트 완료 직전(D-53 12/10) |
| COD-008 | G.722 ITU 시험 벡터 대기 |
| DOC-001 | 팀원 한 명이 `quickstart.md`만 보고 새 서버에서 호 한 통(사용자). 12/10 사전 시험 실행 `test/quickstart/dryrun.sh` 12/12 통과(12/11 단위 검사 3개를 더해 15/15), 기록 양식 `quickstart-record.md` |
| SRT-026 | M6으로 미룸(D-46, 확정) |
| REG-006~017 | 레지스트라 역할, 범위 밖(D-52) |
