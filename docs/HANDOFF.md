# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-04, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M5 게이트 진행 중.** G-01(에이전트 검수)과 그 수정은 main에 있다(PR #8, #9). D-47 확정.
- 브랜치: `m5-gaps`(main에서 시작). M1~M5 미구현 점검에서 나온 일을 했다. PR을 이 갱신과 함께 연다.
- 확인 상태(12/04, `m5-gaps`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과.
  - 스모크 15개 통과(`vbgw_config.py`에 시작 검사 7개, `vbgw_bot.py`에 SIGINT 종료 추가).
  - `reqcheck -strict` 799/820(OVL 접두어를 켬, 열린 21건은 아래).
- 결정: D-39~D-47 확정.

## 이번에 한 일 (M1~M5 미구현 점검, 12/04)

- **점검 결과**: CI 밖 접두어(NAT, OVL, SOK, DTL)까지 넣어 `reqcheck`를 돌렸다. 정리는 `requirements/status.md` 10-X장에 있다.
  - 결정으로 미룬 것: NAT(D-17), SOK(D-35), DTL(D-40).
  - 결정 없이 빠진 것: OVL 하나였다.
- **OVL-001~007**:
  - 기존 시험에 ID를 달았다.
  - 히스테리시스(OVL-003)를 넣었다. 기본 low는 high의 2/3이다.
  - 가벼운 요청 종류를 먼저 거부한다(OVL-002). 대상은 OPTIONS, REGISTER, SUBSCRIBE, PUBLISH, MESSAGE이고, high의 1/2부터 거부한다.
  - 출발지별 503 한도를 넣었다(OVL-006). 샤드당 초당 20건이고, 넘으면 응답 없이 버리고 `sip_shed_unanswered_total`로 센다.
  - CI 접두어에 OVL을 넣었다.
- **V10**: 다음 값은 시작할 때 종료 코드 2로 끝낸다.
  - `-cdr-max-mb`·`-cdr-max-age`가 0이나 음수
  - `-cdr-hook`이 http(s) URL이 아님
  - `-tls-cert-warn`이 0이나 음수
  - `-admin` 주소를 열 수 없음(vbgw, sipproxy, vbgw-media)
- **F9/V15**: SIGINT나 `-drain 0`으로 끝낼 때도 살아 있는 호에 BYE를 보내고 CDR(`cause=drain`)을 남긴다.

## 다음 할 일 (순서대로)

1. **사용자**: `m5-gaps` PR을 확인하고 merge한다.
2. **G-00 랩 종합(사용자, Mac Docker)**: 아래를 차례로 올리고 각 `summary.txt`를 공유받아 `docs/evidence.md`로 닫는다.
   - `LAB_SECURE=1 ./up.sh`: TLS-026, SRT-025 (18장). **D-47 확인**: 기본(`;transport=tls`)과 `-tls-contact sips` 두 형식 모두에서 Asterisk가 보낸 BYE가 TLS로 오는지 본다.
   - `LAB_M5=1 ./up.sh`: CMP-008, OUT-009 (19-1장)
   - `LAB_PROXY=1 LAB_HIDE=1 ./up.sh`: SBC-028 (19-2장)
   - Mac 교차 확인: BTL-010(Python websockets·grpcio TLS), WSK-013·ICE-017(브라우저, `test/webrtc/README.md`)
   - LAB_M5, LAB_HIDE는 Docker 없이 만들었다(문법과 합성 캡처로만 확인). 첫 실행에서 막히면 로그를 받아 고친다.
3. **G-02 판정**: `m5-gate.md`(판정, 남은 P2와 M6 이월), 요구사항 상태, README.
4. **M6**: 계획 초안 `m6-plan.md`. 사용자가 D-48~D-55를 정하면 `requirements/m6.md`와 `m6-sprints.md`를 쓰고 S1을 시작한다. 계획은 S1이 랩과 무관하다는 전제다.

## 막힌 것

- libsrtp 기반 참조 구현(pip 패키지)을 이 작업 환경에 설치하는 것이 허용되지 않았다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.
- 이 작업 환경에는 Docker가 없다. 랩은 사용자 Mac에서만 돈다.

## 사용자 결정 대기

- `m5-gaps` PR merge.
- M6 계획의 열린 결정 D-48~D-55(`m6-plan.md` 9장). G.722(D-54), registrar·NAT(D-52)도 여기 있다.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| TLS-026, SRT-025 | Asterisk TLS·SDES 랩 대기(18장) |
| BTL-010 | Mac 교차 확인 대기 |
| SBC-028 | 은닉 모드 랩 대기(19-2장) |
| CMP-008, OUT-009 | 등록·프로파일 랩 대기(19-1장) |
| WSK-013, ICE-017 | 브라우저 교차 확인 대기 |
| SRT-026 | M6으로 미룸(D-46, 확정) |
| REG-006~017 | 레지스트라 역할, M5 범위 밖 |
