# sipstack — Claude 작업 규칙

이 파일은 어느 노트북, 어느 계정에서 Claude Code를 열어도 같은 방식으로 일하기 위한 프로젝트 규칙이다. 진행 상태는 `docs/HANDOFF.md`에 있다.

## 프로젝트

- **목적**: 사용 수준의 콜 인프라 코어를 Go로 처음부터 만든다(학습용 라이브러리가 아니다).
  1. AI 콜봇 게이트웨이(VBGW)의 기반 엔진
  2. 범용 SIP proxy·B2BUA로도 동작하는 스택
- 구조: `README.md`, `docs/architecture.md`. 결정: `docs/decisions.md`(D-1~). 요구사항: `docs/requirements/`(장별 파일, ID로 추적).
- 현재 마일스톤: M7(v0.7, 고도화 1단계: Linux 실측, 모듈 경로, 공개 서명, `stack` 진입점). 고도화 문서는 `docs/enhancement/`(고도화 폴더)에 둔다: 로드맵 `stack-roadmap.md`, 계획 `m7-plan.md`, 스프린트 `m7-sprints.md`. 명세만 `docs/requirements/m7.md`(reqcheck가 그 폴더를 읽는다). M6 이전 문서(`docs/m6-*` 등)는 이력으로 남는다.

## 세션 시작과 끝

**시작할 때**
1. `git pull`(작업 브랜치면 그 브랜치).
2. `docs/HANDOFF.md`를 읽고, 거기 적힌 "다음 할 일"부터 이어서 한다.
3. 진행 중 스프린트의 `docs/enhancement/m7-sprints.md` 해당 장을 본다.

**끝낼 때 (빠뜨리지 않는다)**
1. 아래 "확인" 명령을 모두 통과시킨다.
2. `docs/HANDOFF.md`를 갱신한다: 한 일, 브랜치와 마지막 커밋, 다음 할 일, 막힌 것, 사용자 결정 대기 항목.
3. 커밋하고 작업 브랜치에 push한다. 미완성이어도 push한다(다른 노트북에서 이어 가야 한다).

## 원칙 (어기지 않는다)

- **제품 코드에 외부 모듈 없음**: `go.mod`에 `require`가 없어야 한다. 표준 라이브러리만 쓴다. 시험 도구(`test/`의 다른 언어나 별도 모듈, 랩 컨테이너)는 예외(D-22).
- **계층**: `test/depcheck`가 의존 방향을 검사한다. `vbgw`는 미디어·봇 코드를, `vbgw-media`는 SIP 코드를 링크하지 않는다(D-24). `proxy`는 `ua`를 쓰지 않는다.
- **샤드를 막지 않는다**: 샤드 고루틴에서 네트워크·DNS·디스크를 기다리지 않는다. 다른 고루틴의 결과는 `Stack.Post`/`PostShard`로 돌려받는다.
- **모든 큐·표에 상한**이 있고, 넘치면 버리고 센다(또는 503).
- **개인정보**: 로그, 지표, 덤프, CDR에 번호, URI 사용자부, 토큰, 키 재료(SRTP 키, 개인 키, ICE 비밀번호)를 그대로 남기지 않는다(`docs/log-sanitizing.md`, `obs/mask.go`).
- **설정**: 새 플래그는 기본값이 있고, 잘못된 값이면 시작할 때 종료 코드 2.
- **복잡도**: 함수 하나는 gocyclo 30 이하(CI). 새 코드는 15 이하를 목표로 한다.

## 요구사항과 시험

- 요구사항 표 형식: ID, 요구사항, 근거(RFC 절), 검수 유형(U T V F L S I B R), 합격 기준. 원칙은 `docs/requirements/00-principles.md`.
- 시험 함수 위에 `// req: XXX-nnn` 태그를 단다. `test/reqcheck`가 표와 대조한다.
- 접두어는 그 기능의 스프린트 끝에 CI의 `reqcheck -prefix` 목록(`.github/workflows/ci.yml`)에 켠다. I 유형(실장비)은 `-skip`으로 두고 랩 증빙이 오면 `docs/evidence.md`로 닫는다.
- 핵심 분기는 변이(조건을 지워 보기)로 시험이 실제로 잡아내는지 확인한다.
- 암호 코드는 RFC 시험 벡터가 있어야 한다. 새 파서와 코덱에는 퍼저를 만들고 CI 야간 작업에 등록한다.

## 확인 명령

```
export PATH=$PATH:/usr/local/go/bin   # 필요하면
gofmt -l .                            # 출력 없어야 함
go vet ./...
go test -race ./...
golangci-lint run ./...               # v2, .golangci.yml
go run ./test/reqcheck -strict -evidence docs/evidence.md -prefix <ci.yml의 목록> .
# 스모크: 실행 파일을 저장소 루트에 빌드한 뒤 test/smoke/*.py (ci.yml의 smoke 단계 참고)
```

## 커밋과 PR

- main에 직접 커밋하지 않는다. 작업 브랜치(예: `m7-s1`)에서 하고 PR로 merge한다.
- 커밋 메시지는 영어, 무엇을 왜 바꿨는지와 요구사항 ID.
- 문서(`docs/`)는 한국어로 쓴다.
- GitHub GraphQL이 막힌 환경이면 PR은 `gh api repos/kchul199/sipstack/pulls`로 만든다.

## 사용자에 대해

- 사용자는 솔루션 아키텍트다. 한국어로 답한다.
- 사용자 결정이 필요한 것(범위, 일정, 동작 변경)은 `docs/decisions.md`에 제안으로 적고 묻는다. 결정 없이 진행해야 하면 "임시 적용"으로 기록하고 알린다.
