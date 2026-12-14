# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-14 14:55 KST, Claude(사용자 Mac 세션). **v0.6.0 릴리스됨.** 작업 브랜치 없음(main `a654231`).

## 지금 상태

- **범위 동결(D-63, 12/11)**: 새 기능은 하지 않는다. M6 게이트는 12/14 통과(사용자 승인). **`v0.6.0`을 12/14 릴리스했다**: 태그는 main `a654231`(PR #23 merge), 릴리스 워크플로 실행 `49221385740` 성공. GHCR `sipstack-{vbgw,vbgw-media,sipproxy}:0.6.0`(`latest`도), GitHub 릴리스에 linux amd64·arm64 tar와 `sha256sums.txt`(받아서 검증함, 실행 파일 버전 `v0.6.0`). 소크(SOK-003~007)는 Linux 서버를 확보한 뒤 한다(D-65, 12/14).
- **코드**: M1~M6 S1~S5와 M6 에이전트 검수(G-01) 수정이 모두 main에 있다(PR #1~#21, 마지막 merge `a289fb1`). 검수의 P0 1건, P1 6건, P2 전부, R13을 고쳤다(`review-m6.md` 7장~7.2).
- **확인 상태(12/11, main `a289fb1`)**: CI 통과(test, lint, images). `reqcheck -strict` 902건 중 884건 연결, 열린 18건은 아래 표. 스모크 16개 통과.
- **소크(D-65, 12/14)**: 12/11 Mac 6시간 소크(main `a289fb1`)는 호 절반이 실패했다. 12/10 코드도 같은 Mac에서 같은 비율로 실패해 코드 회귀가 아니다(`soak.md` 7장). Linux 서버를 확보한 뒤 다시 돌리고, 같은 서버에서 동시 호 한계도 잰다.
- **다음 프로젝트 입력(D-64)**: 주 목표는 범용 SIP 스택이다. 솔루션 개발자(사내 팀과 외부 협력사)가 스택을 고치지 않고 Go import로 쓴다. VBGW는 별도 저장소로 옮긴다. 고도화 계획 초안은 `docs/stack-roadmap.md`이고, 9장 결정 O1~O6이 사용자 검토를 기다린다.
- **팀 공유본**: `docs/confluence/`에 Confluence에 올릴 페이지를 따로 정리했다(12/11). 원본 문서가 바뀌면 함께 고친다.

## 다음 할 일 (순서대로)

1. **Linux 서버가 생기면(D-65)**: `soak.md` 2장 절차로 6시간 소크(SOK-003~007), `test/perf/measure.sh`로 동시 호 한계(`m6-gate.md` 기준 1, 2). 끝나면 `evidence.md`, CI `-skip`, `sizing.md`를 정리하고 `m6-gate.md`에 결과를 더한다. 고칠 것이 나오면 `v0.6.1`.
2. **사용자 결정 대기**(아래)가 나면 `decisions.md`에 기록한다.
3. **다음 프로젝트(D-64)**: `stack-roadmap.md` 초안, 9장 O1~O6 결정 뒤 v0.7부터.
4. Confluence MCP가 연결되면 `docs/confluence/`를 올린다(사용자 확인 뒤).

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
| SOK-003~007 | Linux 서버 확보 뒤 소크로 판정(D-65) |
| COD-008 | G.722 ITU 시험 벡터 대기 |
| REG-006~017 | 레지스트라 역할, 범위 밖(D-52) |

## 이력

마일스톤별 기록은 `m1-plan.md`~`m6-sprints.md`(4장 진행 기록), 게이트는 `m1-gate.md`~`m5-gate.md`, 검수는 `review-*.md`, 결정은 `decisions.md`에 있다. 이 파일의 이전 판은 git 이력에 있다.
