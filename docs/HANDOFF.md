# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-04, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M6 S1~S3 구현 끝, PR 검토 대기.** M5 미구현 점검(PR #10)과 M6 계획(PR #11)은 main에 있다.
- 브랜치: `m6-s1`(main에서 시작). S1, S2, S3를 이 브랜치 하나에 커밋했다. PR을 이 갱신과 함께 연다.
- 확인 상태(12/04, `m6-s1`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과, 문장 커버리지 88.8 %.
  - 스모크 15개 통과(`vbgw_config.py`에 `-bot-rate` 잘못된 값 검사 추가).
  - `reqcheck -strict` 833/864(RSN 접두어를 켬, 열린 31건은 아래).
- 결정: D-48 확정. D-49~D-55는 **임시 적용**(`decisions.md`). D-54에 S3 세부(G.722는 트렁크가 적을 때만, 봇 속도는 프로세스 단위)를 적었다.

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

1. **사용자**: `m6-s1` PR을 확인하고 merge한다. D-49~D-55 임시 적용 내용을 확인한다.
2. **랩(사용자, Mac Docker)**: 결과 `summary.txt`를 받아 `docs/evidence.md`로 닫는다.
   - `LAB_FS=1 ./up.sh`: IOP-001~003(`field-test-m3.md` 20장). 처음 실행이라 막히면 로그를 받아 고친다.
   - SBC 랩 다시: IOP-004.
   - M5에서 이월: `LAB_SECURE=1`(TLS-026, SRT-025, D-47 두 형식), `LAB_M5=1`(CMP-008, OUT-009), `LAB_PROXY=1 LAB_HIDE=1`(SBC-028), Mac 교차 확인(BTL-010, WSK-013, ICE-017).
   - 가능하면 FreeSWITCH 랩에서 G.722 트렁크(`codecs`에 `G722`)로 한 통 걸어 본다.
3. **소크(D-53)**: 별도 Linux 서버에서 24시간(`docs/soak.md`). SOK-003~007을 닫는다.
4. **COD-008**: ITU-T G.722 시험 벡터를 구하면 비트 단위로 맞춘다. 지금은 왕복 SNR로만 확인했다.
5. **M6 S4 이후**: `m6-plan.md`의 다음 스프린트(DTLS-SRTP 등). 시작 전에 `requirements/m6.md`에 S4 요구사항을 쓴다.

## 막힌 것

- 이 작업 환경에는 Docker가 없다. 랩은 사용자 Mac에서만 돈다.
- libsrtp 참조 구현(pip 패키지)을 설치할 수 없었다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.
- G.722 ITU 시험 벡터가 이 환경에 없다(COD-008).

## 사용자 결정 대기

- `m6-s1` PR merge.
- D-49~D-55 임시 적용 확인. 특히 D-54 세부(G.722 opt-in, 봇 속도 프로세스 단위)와 D-53(소크 장소).

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| IOP-001~004 | FreeSWITCH·SBC 랩 대기(20장) |
| SOK-003~007 | 24시간 소크 대기(D-53) |
| COD-008 | G.722 ITU 시험 벡터 대기 |
| TLS-026, SRT-025 | Asterisk TLS·SDES 랩 대기(18장) |
| BTL-010 | Mac 교차 확인 대기 |
| SBC-028 | 은닉 모드 랩 대기(19-2장) |
| CMP-008, OUT-009 | 등록·프로파일 랩 대기(19-1장) |
| WSK-013, ICE-017 | 브라우저 교차 확인 대기 |
| SRT-026 | M6으로 미룸(D-46, 확정) |
| REG-006~017 | 레지스트라 역할, 범위 밖(D-52) |
