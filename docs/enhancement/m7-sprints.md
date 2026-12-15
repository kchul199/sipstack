# M7 스프린트

계획은 `m7-plan.md`, 명세는 `docs/requirements/m7.md`(14장)다. 공수는 Claude 작업일이다. 상태: **초안, 사용자 검토 전**.

## 1. S1 — 모듈 경로와 공개 서명 (3일)

**완료 기준**: 모듈 경로가 `github.com/kchul199/sipstack`이고, 공개 서명에 `internal` 타입이 없으며, 확인 명령과 스모크 16개가 그대로 통과한다. 호 처리 동작은 바뀌지 않는다. S1은 PR 하나로 낸다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S1-01 | 모듈 경로 | `go.mod`, 전체 import 일괄 변경, `-X` 경로, depcheck·lint 설정, 문서 예시 | 전체, `release.yml`, `Dockerfile` | MOD-001·002 | 1 |
| S1-02 | 공개 `clock` | `internal/clock` → `clock`, 사용처 정리 | `clock`, `transaction`, `transport` | MOD-005 | 0.5 |
| S1-03 | 공개 `shard` | `Scheduler`·`Loop`를 `shard`로, 바퀴는 `internal` | `shard`, `internal/shard`, `transaction`, `ua`, `proxy`, `b2b` | MOD-005 | 0.5 |
| S1-04 | 공개 `certs` | `internal/certs` → `certs` | `certs`, `transport`, `cmd/*` | MOD-005 | 0.5 |
| S1-05 | 서명 검사 | 공개 식별자가 `internal` 타입을 드러내면 실패하는 검사, 변이 확인 | `test/pkgcheck` 또는 새 `test/apicheck` | MOD-003 | 0.5 |

## 2. S2 — 진입점, 바깥 모듈, 안내서 (4.5일)

**완료 기준**: `stack`으로 쓴 UAS 예제가 30줄 이하로 돌고, 바깥 모듈 시험이 CI에서 통과한다. MOD, STK 접두어를 CI `reqcheck -prefix`에 켠다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S2-01 | `stack` 진입점 | Config 기본값, 리스너, 샤드별 UAS, Start·Drain·Stop·Collect, 잘못된 설정 오류 | `stack` | STK-001~006 | 1.5 |
| S2-02 | `echouas` 다시 쓰기 | `stack`으로 바꾸고 기존 스모크·부하 시험 통과 | `cmd/echouas` | STK-007 | 0.5 |
| S2-03 | 바깥 모듈 시험 | `test/extmod`, 로컬 모듈 프록시 스크립트, CI 작업, 릴리스 워크플로의 태그 받기 확인 | `test/extmod`, `ci.yml`, `release.yml` | MOD-004·006 | 1 |
| S2-04 | 실행 파일 도우미 | `buildinfo` 공개(D-69), `-X` 경로 다시 맞춤 | `buildinfo`, `cmd/*` | MOD-007 | 0.5 |
| S2-05 | 예제와 doc.go | `stack`·`clock`·`shard`·`certs`의 `doc.go`(Experimental 표시), `Example` | 위 패키지 | STK-008 | 0.5 |
| S2-06 | 안내서 | `docs/library.md`(한국어), README "Start here"에 한 줄 | `docs/library.md`, `README.md` | DOC-009 | 0.5 |

## 3. S3 — Linux 실측 (1일 + 실행, 서버가 생기는 대로)

**완료 기준**: SOK-003~007이 Linux 증빙으로 닫히고, `sizing.md`에 Linux 동시 호 한계가 들어간다. 결함이 나오면 `v0.6.1`로 따로 고친다.

| 번호 | 작업 | 내용 | 파일 | 요구사항 | 공수 |
| --- | --- | --- | --- | --- | --- |
| S3-01 | 서버 준비 안내 | 사양 기록, 커널 설정(파일 수, UDP 버퍼), 빌드와 실행 순서 | `docs/soak.md` | PRF-004 | 0.25 |
| 사용자 | 6시간 소크 | `soak.md` 2장(6시간, D-60) | Linux | SOK-003~007 | — |
| 사용자 | 동시 호 한계 | `test/perf/measure.sh`, N을 올려 가며 | Linux | PRF-004 | — |
| S3-02 | 판정과 정리 | `verdict.json` 판정, `evidence.md`, CI `-skip` 정리, `m6-gate.md`에 결과 | `docs` | SOK-003~007 | 0.25 |
| S3-03 | 산정 갱신 | 코어당·미디어 프로세스당 한계, 측정 환경, 권고 상한 | `docs/sizing.md` | PRF-005 | 0.5 |

## 4. 게이트

`m7-plan.md` 8장 기준으로 S2 뒤(또는 S3 뒤) 한 번 본다. 판정 문서는 `docs/enhancement/m7-gate.md`다.

## 5. 진행 기록

| 날짜 | 내용 |
| --- | --- |
| 2026-12-15 | 계획·요구사항·스프린트 초안. D-67~D-69 제안 |
