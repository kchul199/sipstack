# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-03, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M5 진행 중. S1~S4(F0~F7, F9)의 코드는 끝났다.** S5(F10 벤더 프로파일, F11 Outbound·등록)와 랩·교차 확인, 그 뒤 M5 게이트(D-44: 한 번)가 남았다.
- 브랜치:
  - `m5-s1s2`: PR #4, main에 아직 merge 안 함.
  - `m5-s3s4`: `m5-s1s2` 위에 쌓았다. PR #4가 merge되면 그 뒤에 merge한다.
- 확인 상태(12/03, `m5-s3s4`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과.
  - 스모크 14개 통과(`ws.py` 새로 추가).
  - `reqcheck -strict` 769/776(열린 7건은 아래).
  - 커버리지 88.6 %(CI 방식, 라이브러리만).
- 결정: D-39~D-43은 **임시 적용**, D-45(SBC를 proxy에 붙이는 방식)는 구현 중 결정이고 게이트에서 확인한다. 둘 다 `decisions.md`에 있다.

## 이번에 한 일 (S3·S4)

| 기능 | 내용 | 요구사항 |
| --- | --- | --- |
| 일정 | 중간 게이트를 없애고 S5 뒤 게이트 한 번(D-44) | — |
| F4 SBC | `sbc` 패키지, B2BUA·proxy 연결, `-sbc-rules`, sipproxy `-hide-topology`, `FuzzSBCRules` | SBC-001~027 |
| F5 CDR | `cdr` 패키지, 종료 경로별 원인, 미디어 품질, `vbgw -cdr-dir/-cdr-hook`, 스모크 확인 | CDR-001~013 |
| F6 관리 API | 토큰·TLS·제한·감사, `/calls`, `/media`, `/config`, `/reload`; `/drain`도 이제 토큰이 필요하다 | ADM-001~010 |
| F7 WebSocket | `internal/wsframe`, TCP 전송의 ws·wss 모드, `-ws-listen/-wss-listen/-ws-origins`, 스모크 `ws.py`, `test/webrtc` | WSK-001~012 |
| F9 ICE-lite | `stun` 패키지, 미디어 ICE-lite 에이전트, rtcp-mux, SDP, `vbgw -ice` | ICE-001~016 |

자세한 기록: `m5-sprints.md` 11장, 요구사항 상태: `requirements/status.md` 10-M5, 운영: `operations-vbgw.md` 1-2장·1-3장.

## 다음 할 일 (순서대로)

1. **사용자**: PR #4(`m5-s1s2`)를 확인하고 merge한다. 그 뒤 `m5-s3s4` PR을 확인한다.
2. **사용자 랩 실행**(Mac, Docker): `cd test/field/lab && LAB_SECURE=1 ./up.sh` → 7090, 7000, 7100 → `./down.sh`. 절차는 `field-test-m3.md` 18장.
   - `summary.txt`를 공유받으면 TLS-026, SRT-025를 `docs/evidence.md`로 닫는다.
   - 은닉 모드 캡처(SBC-028) 절차는 아직 없다. S5의 랩 종합에서 만든다.
3. **사용자 교차 확인**:
   - Mac에서 Python websockets(wss), grpcio(TLS) 봇 엔진(BTL-010).
   - 브라우저(`test/webrtc/README.md`)로 WSK-013, ICE-017.
4. **S5**(`m5-sprints.md` 7장): F10 벤더 프로파일(CMP-002~008), F11 Outbound·등록(REG, OUT).
   - 그 김에 ICE 재시작 때 우리 쪽 자격 증명도 새로 만든다(`m5-sprints.md` 11장 "남긴 것").
5. **M5 게이트**(02/10~02/16): 에이전트 검수 다섯 관점, 랩 종합, 판정. 결과는 `docs/m5-gate.md`.

## 막힌 것

- libsrtp 기반 참조 구현(pip 패키지)을 이 작업 환경에 설치하는 것이 허용되지 않았다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.

## 사용자 결정 대기

- D-39~D-43 임시 적용을 확정할지.
- D-45(proxy의 `max_calls`는 진행 중인 첫 INVITE 수, 은닉은 stateful 전용).
- PR #4와 `m5-s3s4` PR의 merge.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| TLS-026 | Asterisk TLS 랩 대기 |
| BTL-010 | Mac 교차 확인 대기 |
| SRT-025 | Asterisk SDES 랩 대기 |
| SRT-026 | 키 수명 재협상, 뒤로 미룸 |
| SBC-028 | 은닉 모드 랩 캡처 대기 |
| WSK-013 | 브라우저 교차 확인 대기 |
| ICE-017 | 브라우저·pion 교차 확인 대기 |
