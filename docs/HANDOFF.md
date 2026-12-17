# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-17, Claude(사용자 Mac 세션). **v0.6.0 릴리스됨.** 고도화 방향(D-66), M7 계획 초안, 상세 계획(`delivery-plan.md`), 오픈소스 교훈(`oss-lessons.md`, D-76). 작업 브랜치 `oss-lessons`(문서만). PR #25 merge 뒤에 push된 상세 계획 커밋도 이 브랜치에 함께 있다.

## 지금 상태

- **범위 동결(D-63, 12/11)**: 새 기능은 하지 않는다. M6 게이트는 12/14 통과(사용자 승인). **`v0.6.0`을 12/14 릴리스했다**: 태그는 main `a654231`(PR #23 merge), 릴리스 워크플로 실행 `49221385740` 성공. GHCR `sipstack-{vbgw,vbgw-media,sipproxy}:0.6.0`(`latest`도), GitHub 릴리스에 linux amd64·arm64 tar와 `sha256sums.txt`(받아서 검증함, 실행 파일 버전 `v0.6.0`). 소크(SOK-003~007)는 Linux 서버를 확보한 뒤 한다(D-65, 12/14).
- **코드**: M1~M6 S1~S5와 M6 에이전트 검수(G-01) 수정이 모두 main에 있다(PR #1~#21, 마지막 merge `a289fb1`). 검수의 P0 1건, P1 6건, P2 전부, R13을 고쳤다(`review-m6.md` 7장~7.2).
- **확인 상태(12/11, main `a289fb1`)**: CI 통과(test, lint, images). `reqcheck -strict` 902건 중 884건 연결, 열린 18건은 아래 표. 스모크 16개 통과.
- **소크(D-65, 12/14)**: 12/11 Mac 6시간 소크(main `a289fb1`)는 호 절반이 실패했다. 12/10 코드도 같은 Mac에서 같은 비율로 실패해 코드 회귀가 아니다(`soak.md` 7장). Linux 서버를 확보한 뒤 다시 돌리고, 같은 서버에서 동시 호 한계도 잰다.
- **고도화 방향(D-64, D-66, 12/14 확정)**: 스택의 중심은 AI Agent 콜봇 게이트웨이 프레임워크다. 사내 Go 개발자가 제품 안에 넣어 한 프로세스로 배포한다. Agent 플랫폼은 사내 하나, PBX·SBC 기종은 프로젝트마다 달라 스택이 프로파일로 흡수한다. 외부 협력사는 범위에서 뺐다. 계획은 `docs/enhancement/stack-roadmap.md`(12/14 다시 씀, 고도화 문서는 모두 `docs/enhancement/`): v0.7 Linux 실측·바깥 import, v0.8 콜봇 프레임워크·한 프로세스, v0.9 장비 프로파일·상호 운용 매트릭스·API 정리, v1.0 고정과 실증. 9장 Q1~Q8이 사용자 답을 기다린다.
- **팀 공유본**: `docs/confluence/`에 Confluence에 올릴 페이지를 따로 정리했다(12/11). 원본 문서가 바뀌면 함께 고친다.

## 다음 할 일 (순서대로)

1. **Linux 서버가 생기면(D-65)**: `soak.md` 2장 절차로 6시간 소크(SOK-003~007), `test/perf/measure.sh`로 동시 호 한계(`m6-gate.md` 기준 1, 2). 끝나면 `evidence.md`, CI `-skip`, `sizing.md`를 정리하고 `m6-gate.md`에 결과를 더한다. 고칠 것이 나오면 `v0.6.1`.
2. **사용자 결정 대기**(아래)가 나면 `decisions.md`에 기록한다.
3. **M7(v0.7)**: 계획 초안 `docs/enhancement/m7-plan.md`, 명세 `docs/requirements/m7.md`(14장), 스프린트 `docs/enhancement/m7-sprints.md`. 사용자 검토와 D-67~D-69 결정 뒤 S1(모듈 경로, 공개 서명)부터 브랜치 `m7-s1`에서 한다. S1 동안 다른 코드 브랜치를 열지 않는다(import 일괄 변경). **D-67(저장소가 public)은 v0.7.0 태그 전에 정해야 한다.** v0.8 설계 전에는 로드맵 9장 Q1(사내 Agent 규격), Q2(첫 PBX·SBC 기종) 답이 필요하다.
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
- **D-77(v0.6.1: 래칭 주입 L20, SRTP 키 변경 뒤 롤오버 L21, 트렁크 자격 증명 L26 확인)**. M7 S1 전에 하자는 제안.
- D-76(오픈소스 교훈의 기준과 우선순위, `docs/enhancement/oss-lessons.md`). 12/17 출처 대조 끝남(L1~L38).
- **D-73(최종 저장소 위치와 모듈 경로, M7 S1 전)**, D-70~D-72(M8 설계: 미디어 방식, 실행 모델, 설정 모델), D-74(버전·지원 규칙), D-75(템플릿 저장소). 근거는 `docs/enhancement/delivery-plan.md`(12/15).
- D-67(저장소 공개 상태, v0.7.0 태그 전), D-68(Linux 서버가 늦을 때), D-69(공개로 올릴 internal 패키지).
- `enhancement/stack-roadmap.md` 9장 Q1~Q8(사내 Agent 규격, 첫 PBX·SBC 기종, Linux 서버 시점, 문서 언어, 요청 처리 시간, VBGW 이전 시 git 이력, 라이선스 표기, echobot).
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
