# M7 수행 계획 (v0.7: 신뢰 기준선과 바깥 import)

작성 2026-12-15. 상태: **초안, 사용자 검토 전**. 입력은 `stack-roadmap.md` 4.1과 D-66이다. 기능별 요구사항은 `docs/requirements/m7.md`(14장), 스프린트는 `m7-sprints.md`다. 요구사항 파일만 `docs/requirements/`에 둔다. `test/reqcheck`가 그 폴더만 읽기 때문이다.

## 1. 목표

**M7이 끝나면 사내 Go 개발자가 자기 저장소에서 `go get`으로 sipstack 태그를 받아, `internal`을 쓰지 않고 UAS를 띄울 수 있어야 한다. 또 노드 하나가 몇 호를 받는지 Linux 실측 값으로 말할 수 있어야 한다.**

M7 범위가 아닌 것은 다음과 같다. 콜봇 프레임워크(`callbot`), 한 프로세스 구성, Agent 커넥터는 M8(v0.8)에서 한다. 장비 프로파일 확장과 API 안정성 등급은 M9(v0.9)에서 한다. M7은 그 일들이 설 바닥을 만든다.

## 2. 지금 상태 (2026-12-15 조사)

| 번호 | 문제 | 근거 |
| --- | --- | --- |
| G1 | 모듈 경로가 `sipstack`이다. 다른 저장소에서 `go get`할 수 없다 | `go.mod` |
| G2-a | 공개 서명에 `internal/shard`가 있다: `transaction.StackConfig.NewTU`, `Stack.Loops`, `NewManager`, `ua.NewUAS`, `ua.NewUAC`, `ua.NewRegistration`, `proxy.New` | `transaction/stack.go:55,201`, `ua/uas.go:80`, `ua/uac.go:227`, `ua/register.go:116`, `proxy/proxy.go:231` |
| G2-b | 공개 서명에 `internal/clock`이 있다: `transaction.NewStack`, `NewManager`, `transport.UDPConfig.Clock`, `TCPConfig.Clock` | `transaction/stack.go:115`, `transport/udp.go:33`, `transport/tcp.go:78` |
| G2-c | 공개 필드에 `internal/certs`가 있다: `transport`의 TLS 설정 `Cert *certs.Store`. 바깥 모듈은 TLS 리스너를 만들 수 없다 | `transport/tls.go:32` |
| G3 | 가장 작은 UAS도 전송·트랜잭션·샤드를 손으로 엮어야 한다. `echouas`는 설정 부분만 약 25줄이고 `internal/clock`, `internal/shard`를 import한다 | `cmd/echouas/main.go:98-111` |
| G4 | 실행 파일이 `internal/buildinfo`, `tlsflag`, `adminapi`를 쓴다. 제품을 만드는 프로젝트는 이것을 쓸 수 없다. 빌드 버전 주입(`-X sipstack/internal/buildinfo.Version`)도 모듈 경로에 묶여 있다 | `cmd/*`, `release.yml:52`, `deploy/docker/Dockerfile:23` |
| G5 | Linux 소크(SOK-003~007)와 동시 호 한계 실측이 없다. 지금 산정은 CPU로 계산한 코어당 300~450통이고, 실측은 미디어 프로세스 하나에 350통(12/10, Mac)뿐이다 | D-65, `sizing.md` |
| G6 | **저장소가 공개(public)다.** D-64·D-66은 공개 배포를 하지 않는다고 정했다. 모듈 경로를 `github.com/...`로 바꾼 뒤 누군가 `go get`하면 공개 모듈 프록시(proxy.golang.org)와 체크섬 DB에 남는다 | `gh repo view`(12/15) |

`internal/wsframe`은 `vbg/ws`가 타입 없는 상수로만 다시 내보내므로 바깥에서 문제가 되지 않는다. `internal/rtmetrics`는 `obs` 안에서만 쓴다.

## 3. 기능 목록

| 번호 | 기능 | 우선 | 접두어 | 공수(일) | 스프린트 |
| --- | --- | --- | --- | --- | --- |
| F1 | 모듈 경로 변경: `github.com/kchul199/sipstack`, 모든 import, ldflags, depcheck·lint 설정 | P0 | MOD(새) | 1 | S1 |
| F2 | 공개 서명에서 `internal` 제거: 공개 `clock`, 공개 `shard`(Scheduler와 Loop만), 공개 `certs` | P0 | MOD | 2 | S1 |
| F3 | `stack` 진입점: 전송·트랜잭션·샤드를 한 번에 띄우는 기본 설정, 드레인과 종료, 지표 | P0 | STK(새) | 2 | S2 |
| F4 | 바깥 모듈 시험: `test/extmod`(별도 `go.mod`, `replace` 없음)를 CI에서 빌드·실행 | P0 | MOD | 1 | S2 |
| F5 | 실행 파일 도우미 공개: `buildinfo` 공개, `tlsflag`·`adminapi`는 공개 여부 판단(D-69) | P1 | MOD | 1 | S2 |
| F6 | 라이브러리 안내서(한국어): 받기, UAS 예제, 업그레이드 규칙 | P0 | DOC | 0.5 | S2 |
| F7 | Linux 실측: 6시간 소크(SOK-003~007), 동시 호 한계, `sizing.md` 실측 값 | P0 | SOK, PRF | 1 + 실행 | S3 |

공수 합계는 약 8.5일이다(Claude 작업일). Linux 서버 준비와 소크 실행 시간(6시간 이상, 사용자 몫)은 뺐다. 일정이 밀리면 F5를 M8로 넘긴다. M8에서 VBGW를 프레임워크 위로 다시 올릴 때 실행 파일 도우미도 함께 정리되기 때문이다.

## 4. 기능별 범위

| 기능 | 포함 | 제외 |
| --- | --- | --- |
| F1 | `go.mod` 경로, 저장소 전체 import 바꾸기(`gofmt -r`가 아니라 도구로 일괄), `release.yml`·`Dockerfile`의 `-X` 경로, `test/depcheck`, `.golangci.yml`, 문서의 import 예시 | 패키지 이름 변경, 패키지 합치기 |
| F2 | `internal/clock` → `clock`(Clock, Real, 시험용 Fake). `internal/shard`에서 `Scheduler` 인터페이스와 `Loop`만 공개 `shard`로, 바퀴(`Wheel`)는 `internal`에 남김. `internal/certs` → `certs`(Store, 다시 읽기, 만료 경고). 공개 서명에 `internal` 타입이 0개임을 시험으로 검사 | `ua`·`transaction`의 생성자 모양 바꾸기(M9 확장 지점 정리에서 한다) |
| F3 | `stack.New(Config, Handler)`: UDP·TCP·TLS·WebSocket 리스너, 샤드 수, 큐 길이, 출발지 속도 제한, 로거, 덤프. `Start`, `Drain(ctx)`, `Stop`, `Collect`. 기본값만으로 동작. 샤드마다 UAS를 만드는 일을 감춘다. `echouas`를 `stack`으로 다시 쓴다 | UAC·B2BUA 진입점(M8 `callbot`), proxy 진입점 |
| F4 | `test/extmod`: 바깥 모듈이 예제 UAS를 빌드하고 OPTIONS 한 번에 200을 받는다. CI는 작업 트리로 만든 로컬 모듈 프록시(`GOPROXY=file://…`)를 써서 네트워크와 토큰 없이 돈다. 태그를 단 뒤에는 실제 저장소에서 그 태그를 받는 확인을 릴리스 워크플로에 넣는다 | sipstack 밖 저장소의 CI(M8 뒤 vbgw 이전 때) |
| F5 | `internal/buildinfo` → `buildinfo`(제품이 자기 버전을 주입). `tlsflag`, `adminapi`는 D-69 결정대로 | 관리 API 기능 추가 |
| F6 | `docs/library.md`: `GOPRIVATE`(저장소가 비공개가 되면), `go get`, 30줄 UAS, 지표·로그 연결, 업그레이드와 폐기 규칙의 v1 전 임시 규칙 | 콜봇 프레임워크 안내(M8) |
| F7 | `soak.md` 2장 절차를 Linux 서버에서 6시간(D-60, D-65). 소크에 SRTP를 켠 60분 호를 섞어 SRTP 롤오버(약 21.8분)와 세션 타이머 갱신을 실제 호로 지난다(`oss-lessons.md` L3). `test/perf/measure.sh`로 동시 호를 올려 가며 실패율 0.1 %와 INVITE 지연 기준의 한계를 잰다. 결과로 `evidence.md`, CI `-skip`, `sizing.md`, `m6-gate.md` 정리. 고칠 결함이 나오면 `v0.6.1`로 따로 낸다 | 24시간 소크(v1.0), 한 프로세스 구성의 측정(M8 뒤) |

## 5. 순서와 의존

1. **S1(F1, F2)을 먼저 한다.** 모든 파일의 import가 바뀌므로 다른 작업 브랜치와 겹치면 충돌이 크다. S1 동안 다른 코드 브랜치를 열지 않는다.
2. S2(F3~F6)는 S1 merge 뒤에 한다.
3. S3(F7)는 Linux 서버가 생기는 대로 S1·S2와 따로 한다. 측정 대상 코드는 v0.6.0(또는 v0.6.1)이다. M7 코드로 다시 잴 필요는 없다. M7은 import 경로와 진입점만 바꾸고 호 처리 경로를 바꾸지 않기 때문이다(변경이 생기면 다시 잰다).
4. 서버가 M7 끝까지 없으면 F7만 남기고 게이트를 판정한다(9장 D-68).

## 6. 시험과 확인

- CLAUDE.md의 확인 명령 전부(gofmt, vet, race 시험, golangci-lint, reqcheck, 스모크 16개).
- 새 시험 도구 `test/pkgcheck`(이미 있음)에 공개 서명 검사를 더하거나 새 검사를 만든다: 공개 패키지의 공개 식별자가 `internal` 타입을 드러내면 실패한다(MOD-003).
- `test/extmod`의 CI 작업(MOD-004).
- 변이 확인: 공개 서명에 `internal` 타입을 하나 되살렸을 때 MOD-003 검사가 실패하는지 본다.
- 접두어 MOD, STK를 S2 끝에 CI `reqcheck -prefix`에 켠다. SOK-003~007은 S3 증빙이 오면 `-skip`에서 뺀다.

## 7. 위험

| 위험 | 영향 | 대응 |
| --- | --- | --- |
| import 일괄 변경이 열린 브랜치와 충돌 | merge 비용 | S1 동안 다른 코드 브랜치를 열지 않는다. S1을 한 PR로 낸다 |
| 공개 `clock`·`shard`·`certs`가 v1까지 굳는다 | 나중에 바꾸기 어려움 | 셋 다 Experimental로 표시하고(M9에서 등급 정리) 공개 범위를 최소로 한다 |
| 저장소가 공개인 채로 경로를 바꾸고 태그를 단다 | 공개 프록시에 모듈이 남아 지울 수 없다 | **v0.7.0 태그 전에** D-67을 정한다 |
| Linux 서버가 늦다 | 용량 수치 없이 M8로 감 | F7만 따로 닫는다(D-68). M8 설계는 막지 않는다 |
| Linux에서도 소크 실패가 재현된다 | 코드 결함일 수 있다 | `v0.6.1`로 고친다. M7 S1·S2와 별도 브랜치 |

## 8. 게이트 (M7 완료 기준)

1. 바깥 모듈(`test/extmod`)이 `replace` 없이 sipstack을 받아 빌드하고, OPTIONS에 200을 받는다(CI).
2. 공개 패키지의 서명에 `internal` 타입이 0개다(MOD-003).
3. `stack`으로 쓴 UAS 예제가 30줄 이하이고 `Example`로 실행된다(STK).
4. 확인 명령 전부 통과, 스모크 16개 통과, `reqcheck -strict`에서 새 접두어가 모두 연결된다.
5. Linux 6시간 소크로 SOK-003~007이 닫히고 `sizing.md`에 Linux 실측 값이 들어간다(D-68에 따라 따로 닫을 수 있다).
6. `v0.7.0` 태그와 릴리스 노트(`docs/releases/v0.7.0.md`). 이 판부터 import 경로가 바뀐다는 것을 맨 앞에 적는다.

## 9. 결정이 필요한 것

`decisions.md`에 제안으로 적었다(D-67~D-69).

| 번호 | 질문 | Claude 제안 |
| --- | --- | --- |
| D-67 | 저장소 공개 상태. 지금 public이지만 D-64·D-66은 공개 배포를 하지 않는다 | 비공개(private)로 바꾼다(저장소 설정, 사용자 작업). 그 뒤 사내 개발자는 `GOPRIVATE=github.com/kchul199/*`와 저장소 읽기 권한으로 받는다. 공개로 두려면 공개 배포를 허용하는 결정이 먼저 필요하다 |
| D-68 | Linux 서버가 M7 끝까지 없을 때 | F7만 남기고 M7 게이트를 판정한다. SOK-003~007은 `-skip`에 둔 채 M8을 시작한다 |
| D-69 | 공개로 올릴 패키지 | `clock`, `shard`(Scheduler·Loop만), `certs`, `buildinfo`를 공개한다. `tlsflag`(플래그 묶음)와 `adminapi`(관리 API 서버)는 M8에서 `callbot` 설정과 함께 정한다. 그때까지 `internal`에 둔다 |
