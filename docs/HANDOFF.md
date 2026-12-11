# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-11 14:10 KST, Claude(사용자 Mac 세션). 작업 브랜치 `m6-close`(main `a289fb1`에서 땀, PR 아직 없음).

## 지금 상태

- **범위 동결(D-63, 12/11)**: 새 기능은 하지 않는다. 남은 일은 6시간 소크 판정, 소크 결함 수정, `m6-gate.md`, `v0.6.0` 태그뿐이다.
- **코드**: M1~M6 S1~S5와 M6 에이전트 검수(G-01) 수정이 모두 main에 있다(PR #1~#21, 마지막 merge `a289fb1`). 검수의 P0 1건, P1 6건, P2 전부, R13을 고쳤다(`review-m6.md` 7장~7.2).
- **확인 상태(12/11, main `a289fb1`)**: CI 통과(test, lint, images). `reqcheck -strict` 902건 중 884건 연결, 열린 18건은 아래 표. 스모크 16개 통과.
- **소크(D-60)**: 12/11 11:07~17:07 KST 실행 중. main `a289fb1`, 동시 350호, 5 CPS, 통화 120초, RTP 포함, 부하 5.5시간 + 무부하 30분, 워밍업 1시간. 결과는 `/tmp/soak-6h-20261211/`(`verdict.json`, `soak.csv`, `load.jsonl`, `svg/`). SOK-007은 부하 3시간째(14:07) `auth.test -test.run TestServerTimingSimilar`를 5번 돌려 `sok007.log`에 남긴다. 보는 법: `test/perf/soakwatch.sh /tmp/soak-6h-20261211 30`.
- **다음 프로젝트 입력(D-64)**: 주 목표는 범용 SIP 스택이다. 솔루션 개발자(사내 팀과 외부 협력사)가 스택을 고치지 않고 Go import로 쓴다. VBGW는 별도 저장소로 옮긴다. 고도화 계획 초안은 `docs/stack-roadmap.md`이고, 9장 결정 O1~O6이 사용자 검토를 기다린다.
- **팀 공유본**: `docs/confluence/`에 Confluence에 올릴 페이지를 따로 정리했다(12/11). 원본 문서가 바뀌면 함께 고친다.

## 다음 할 일 (순서대로)

1. **소크 판정(17:07 뒤)**: `verdict.json`으로 SOK-003~006, `sok007.log`로 SOK-007을 판정한다. 결과를 `soak.md` 7장에 쓰고 `evidence.md`에 행을 넣은 뒤 CI `-skip`에서 SOK-003~007을 뺀다. SOK-004(힙 기울기)는 1시간 소크에서 vbgw 4.99 %/시간으로 넘었다(`soak.md` 6.1, 포화로 봄). 다시 넘으면 `go build -tags soakprof`와 `VBGW_HEAPPROF_DIR`로 본다.
2. **소크 결함 수정**: 나오면 고친다. 회귀 시험과 변이 확인을 붙인다.
3. **`m6-gate.md`**: `m6-plan.md`의 게이트 기준별 판정. 그다음 `m6-close` PR(사용자가 merge).
4. **`v0.6.0` 태그**: 사용자에게 다시 묻고 push한다. 태그를 push하면 GHCR 이미지와 GitHub 릴리스가 공개된다. 태그 커밋이 main에 있어야 릴리스 워크플로가 돈다. 노트는 `docs/releases/v0.6.0.md`.
5. `docs/confluence/`의 소크·게이트 결과 자리를 채운다.

## 볼 것 (결함은 아님, 다시 나오면 조사)

- `LAB_SECURE` 7090 호(Asterisk Echo 경로)에서 DTMF 키 한 번에 RFC 4733 패킷이 약 1초 동안 초당 약 1,500개 돌았다(`evidence/20261209-133805`). Asterisk가 받은 DTMF를 같은 레그로 되보낸 것으로 보인다. 미디어 중계에 DTMF 속도 상한이 필요한지 본다.
- SBC 랩(`evidence/20261209-153927`) 2차 호 시작 때 echobot 송신 큐가 프레임 1,104개를 버렸다(`tx_dropped`). 판정은 PASS였다.
- COD-008: ITU-T G.722 시험 벡터를 구하면 비트 단위로 맞춘다. 지금은 왕복 SNR로만 확인했다.

## 막힌 것

- 클라우드 세션에는 Docker가 없다. 사용자 Mac 세션에서는 Claude가 랩을 올리고 내리고, 통화는 사용자가 소프트폰(1001 Linphone, 1002 Zoiper)으로 건다.
- libsrtp 참조 구현을 설치하지 못해 SRTP 교차 확인은 Asterisk 랩(SRT-025)으로 대신했다.
- 24시간 소크와 실서버 성능 측정은 Linux 서버가 생기면 한다(D-53, D-60).
- Confluence MCP 연결이 실패한 상태다(12/11). 연결되면 `docs/confluence/`를 올린다(사용자 확인 뒤).

## 사용자 결정 대기

- D-62: multipart에서 `handling` 파라미터가 없는 부분을 optional로 보는 임시 적용을 확정할지.
- `stack-roadmap.md` 9장 O1~O6(협력사 배포 경로, 문서 언어, VBGW 이전 시 git 이력, 라이선스, 기능 요청 처리 시간, echobot).
- 저장소 라이선스: 이미지 OCI 라벨 `licenses`가 `NOASSERTION`이다(PKG-004).
- D-51: 팀이 붙일 상용 교환기·SBC 이름.
- merge 조건: CI 통과를 branch protection으로 걸지(PR #14, #20이 CI 전에 merge된 적이 있다).

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| SOK-003~007 | 6시간 소크 판정 대기(D-60, 12/11 실행 중) |
| COD-008 | G.722 ITU 시험 벡터 대기 |
| REG-006~017 | 레지스트라 역할, 범위 밖(D-52) |

## 이력

마일스톤별 기록은 `m1-plan.md`~`m6-sprints.md`(4장 진행 기록), 게이트는 `m1-gate.md`~`m5-gate.md`, 검수는 `review-*.md`, 결정은 `decisions.md`에 있다. 이 파일의 이전 판은 git 이력에 있다.
