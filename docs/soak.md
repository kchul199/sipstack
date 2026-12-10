# 소크 시험 절차 (SOK-001~008)

작성 2026-12-04(M6 S1). 24시간 소크는 프로젝트 완료 직전에 마지막 코드로 한 번 돌린다. 지금 계획으로는 M6 S5를 마친 뒤 M6 게이트 직전이다(D-35, D-53 12/10). 장소는 사용자 Mac이고, 그때 별도 Linux 서버가 있으면 거기서도 돌린다(D-53). 그 전에 1시간 짧은 소크를 한 번 돌린다(6장). 이 문서는 도구, 실행 순서, 판정, 보고서 형식을 정한다.

## 1. 도구

| 도구 | 하는 일 | 요구사항 |
| --- | --- | --- |
| `tools/sipsim -scenario call -calls N -rtp -cps R -hold H -duration D -every 60s` | 동시 호 N개를 유지한다. 호가 끝나면 R의 속도 안에서 새 호를 건다. 호마다 양방향 G.711 RTP를 흘리고, 돌아오지 않은 호(`rtp_silent`)를 센다 | SOK-001 |
| `tools/soak scrape -url …/metrics -url … -every 60s -for 24h -out soak.csv` | 1분마다 프로세스별로 고루틴, 살아 있는 힙, fd, 호·레그·다이얼로그·포트·봇 세션 수를 CSV에 남긴다 | SOK-002, SOK-009 |
| `tools/soak analyze -in soak.csv -warmup 1h -idle-from 23h -svg out/` | 판정 JSON(SOK-003, SOK-004, SOK-006)과 계열별 SVG 그래프를 만든다 | SOK-003~006 |
| `tools/soak sample -pid … -calls N` | 한 시점의 CPU·메모리를 호당 값으로 낸다(성능 측정 겸용) | PRF-001 |
| `test/perf/minisoak.sh` | 위 도구를 몇 분 동안 이어서 돌려 보는 짧은 연습 | — |
| `test/perf/soakwatch.sh` | 돌고 있는 소크를 다른 터미널에서 본다(`soak.csv` 최신 행, 부하 진행, 프로세스 CPU·RSS). 읽기만 한다 | — |

## 2. 실행 (24시간)

1. 실서버에 빌드한 실행 파일을 올린다. 봇 엔진은 운영 것이 없으면 `test/botengine`(에코)을 쓴다.
2. `vbgw-media`, `vbgw`를 운영 설정으로 띄운다. `-admin`을 켜고, 가능하면 `-srtp`와 녹취 같은 운영 기능도 켠다.
3. 수집을 시작한다: `soak scrape -url http://<vbgw-admin>/metrics -url http://<media-admin>/metrics -every 60s -for 24h5m -out soak.csv`
4. 부하를 건다. 동시 호는 산정 용량의 70 %로 하고, 평균 통화 2분, 23시간 동안 건다: `sipsim -target <vbgw> -scenario call -calls <N> -cps <N/120 이상> -hold 120s -duration 23h -rtp -every 300s > load.jsonl`
5. 부하가 끝난 뒤 1시간 더 수집한다(SOK-006 판정용).
6. 판정한다: `soak analyze -in soak.csv -warmup 1h -idle-from 23h -svg graphs/ > verdict.json`
7. AUT-019(인증 타이밍, SOK-007)는 부하 중에 `-register` 트렁크 하나로 401 왕복 시간을 따로 잰다.

## 3. 판정 기준

| ID | 기준 | 어디서 보나 |
| --- | --- | --- |
| SOK-003 | 처음 1시간(워밍업 1시간 뒤)과 마지막 1시간의 평균을 비교해 고루틴, fd, 포트, 다이얼로그, TCP 연결 증가가 2 % 이하 | `verdict.json`의 SOK-003 |
| SOK-004 | 살아 있는 힙(GC 뒤)의 기울기가 평균의 시간당 1 % 이하 | SOK-004 |
| SOK-005 | 우리 원인의 호 실패율 0.1 % 이하, `rtp_silent` 0 | `load.jsonl` 마지막 줄의 `failed`, `timeouts`, `rtp_silent` ÷ `started` |
| SOK-006 | 부하를 멈추고 5분 뒤 호, 레그, 다이얼로그, 포트, 봇 세션이 모두 0 | SOK-006 |
| SOK-007 | 인증 왕복 시간의 중앙값과 99 %값 | 별도 측정 |

## 4. 보고서 형식

`docs/soak-<날짜>.md`에 다음을 담는다.
- 환경: 서버 사양, OS, Go 판, 커밋, 플래그 전부
- 부하: N, CPS, 통화 시간, 실제 시작한 호 수
- 판정 표: SOK-003~007, 통과·실패, 값
- 그래프: `graphs/`의 고루틴, 힙, fd, 호 수(프로세스마다)
- 실패가 있으면 원인과 조치

증빙은 `docs/evidence.md`에 보고서 경로와 함께 적고 SOK-003~007의 `-skip`을 푼다.

## 5. 짧은 연습 결과 (2026-12-04, 이 작업 환경)

`test/perf/minisoak.sh`의 조건은 다음과 같다.
- 동시 100호, 20 CPS, 통화 20초, RTP를 흘렸다.
- 부하 200초 뒤 330초를 쉬었고, 15초마다 수집했다.

결과:
- 호 1000개가 모두 성공했다. RTP는 999,808개를 보내 999,479개가 돌아왔고, `rtp_silent`는 0이었다.
- 부하가 끝나고 5분 뒤 두 프로세스의 호, 레그, 포트, 봇 세션이 모두 0으로 돌아왔다(SOK-006 판정 통과).
- 도구가 처음부터 끝까지 이어서 동작하는 것을 확인했다. 시간이 짧아 누수 판정(SOK-003, 004)에 쓸 수는 없다.
