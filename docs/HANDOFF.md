# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-03, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M5 진행 중. S1(F0, F1)과 S2(F2, F3)의 코드는 끝났다.** 랩·교차 확인과 M5-A 게이트가 남았다.
- 작업 브랜치: `m5-s1s2` (main에 아직 merge 안 함). PR은 이 갱신과 함께 연다.
- 확인 상태(12/03): `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과, 스모크 13개 통과, `reqcheck -strict` 691/695(열린 4건은 아래), 커버리지 89.3 %.
- 결정: D-39~D-43은 **임시 적용**(`decisions.md`). 사용자 확인 대기.

## 이번에 한 일 (S1·S2)

| 기능 | 내용 | 요구사항 |
| --- | --- | --- |
| F0 | RFR-018 시험 보강, `sipproxy -fork-cleanup` | RFR-018, CMP-001 |
| F1 TLS | `internal/certs`, TLS 전송, RFC 5922 확인, SIPS 규칙, `-tls-*` 플래그, `tools/mkcert`, 스모크 `tls.py` | TLS-001~025 |
| F2 봇 TLS | `wss://`, `grpcs://`, `-bot-ca/-bot-cert/-bot-key`, 스모크 `vbgw_bot_tls.py` | BTL-001~009 |
| F3 SRTP | `srtp` 패키지, SDES, 미디어·mctl·b2b 연결, `vbgw -srtp`, 키 마스킹, 스모크 `srtp.py`, 랩 `LAB_SECURE=1` | SRT-001~024 |

자세한 기록: `m5-sprints.md` 11장, 요구사항 상태: `requirements/status.md` 10-M5.

## 다음 할 일 (순서대로)

1. **사용자 랩 실행**(Mac, Docker): `cd test/field/lab && LAB_SECURE=1 ./up.sh` → 7090, 7000, 7100 → `./down.sh`. 절차는 `field-test-m3.md` 18장. `summary.txt`를 공유받아 TLS-026, SRT-025를 `docs/evidence.md`로 닫는다.
   - 처음이면 이미지에 SRTP 모듈이 있는지부터 본다(18장 "막힐 때").
2. **사용자 교차 확인**: Mac에서 Python websockets(wss), grpcio(TLS) 봇 엔진과 붙여 본다(BTL-010). 절차는 아직 없다. `field-test-m3.md` 14장의 `run_ws.sh`, `run_grpcio.sh`를 TLS판으로 만드는 것이 다음 작업이다.
3. **M5-A 게이트(S2-12)**: 보안 관점 에이전트 검수(암호 코드: `srtp`, `internal/certs`, `transport/tls.go`, `sdp/crypto.go`, `obs/mask.go`). 결과는 `docs/m5-gate.md`.
4. 그 뒤 S3(F4 SBC 정책, F5 CDR). `m5-sprints.md` 4장.

## 막힌 것

- libsrtp 기반 참조 구현(pip 패키지)을 이 작업 환경에 설치하는 것이 허용되지 않았다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.

## 사용자 결정 대기

- D-39~D-43 임시 적용을 확정할지(`decisions.md` 맨 끝).
- PR `m5-s1s2` merge 여부.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| TLS-026 | Asterisk TLS 랩 대기 |
| BTL-010 | Mac 교차 확인 대기 |
| SRT-025 | Asterisk SDES 랩 대기 |
| SRT-026 | 키 수명 재협상, S3 이후로 미룸 |
