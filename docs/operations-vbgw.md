# VBGW 운영: 상태 확인, 드레인, 재시작 (HAA-008)

대상은 `cmd/vbgw`(시그널링)와 `cmd/vbgw-media`(미디어·봇 연결)이다. 결정 D-19(HA 1단계: 노드 여러 대를 앞단이 나눠 받고, 노드가 내려갈 때 진행 중 호는 보존하지 않음), D-24(두 프로세스).

## 1. 상태 확인 (`-admin`)

`vbgw -admin 127.0.0.1:9100`처럼 켠다. 앞단이나 감시 시스템이 닿는 주소로만 연다(인증이 없다).

| 경로 | 200 | 503 |
| --- | --- | --- |
| `/healthz` | 프로세스가 돈다 | 치명 오류 보고 뒤(`OnFatal`, `operations-faults.md`) |
| `/readyz` | 새 호를 받을 수 있다 | 본문이 원인: `draining`(SIGTERM 뒤), `no media process`(연결된 미디어 프로세스 0), `no bot engine`(봇 전용 모드에서 봇 엔진에 닿는 미디어 프로세스 0), `overloaded`(진행 중 호가 `-max-calls`의 90 % 이상) |
| `/metrics` | Prometheus 텍스트 | — |

- 시작 순서(HAA-005): 미디어 프로세스 연결(최대 10초, 하나도 안 되면 종료 코드 1) → SIP 소켓 → `/readyz`. 봇 전용 모드(`-bot`, `-agent` 없음)에서는 미디어 프로세스가 첫 stats 질의(2초 주기)에 `bot: ok`로 답한 뒤에 200이 된다.
- 봇 엔진 확인은 `vbgw-media -bot-probe`(기본 5초)의 TCP 연결 시험과 실제 호의 연결 결과다. 토큰 오류처럼 TCP는 되지만 세션이 거절되는 경우는 호가 실패해야(30초 보류) 드러난다. `vbgw-media -stats`의 `bot_auth_failed`를 감시한다.
- 주요 지표: `vbgw_calls`, `vbgw_legs`, `vbgw_calls_refused_total`, `vbgw_b_failed_total{class}`, `vbgw_ring_timeouts_total`, `vbgw_orphans_total`, `vbgw_media_up`, `vbgw_media_busy{node}`, `vbgw_media_lost_calls_total`, `vbgw_media_failovers_total`, `vbgw_mctl_rtt{le}`(구간별, 누적 아님), `vbgw_mctl_timeouts_total`, 스택과 UDP 전송 지표.

## 2. 드레인과 종료 (HAA-003, HAA-004, D-36)

`SIGTERM`을 보내면 새 호를 막고, 남은 호를 상태에 따라 가장 부드러운 방법으로 내보낸다. 호가 0이 되는 순간 종료한다.

1. 즉시: `/readyz` 503 `draining`. 새 대화 밖 요청(INVITE, OPTIONS)은 503 + Retry-After. 앞단이 OPTIONS로 감시하면 이것으로 노드를 뺀다(HAA-006).
2. 즉시, 진행 중 호를 상태별로:

| 호 상태 | 처리 | 고객이 느끼는 것 |
| --- | --- | --- |
| 응답 전(봇 연결 중, 상담사 벨) | 503 + Retry-After, 상담사 레그는 CANCEL. 앞단(dispatcher failure_route)이 다른 노드로 다시 보낸다 | 연결음이 조금 길어진다 |
| 봇과 대화 중 | 봇에 `shutdown{deadline_ms = soft}`(봇 규격 0.3). 봇이 마무리 인사 뒤 끊거나 상담사로 넘긴다 | 자연스러운 종료 |
| 상담사와 브리지 중 | 고객 쪽에 REFER + Replaces(상담사 레그): 장비가 고객과 상담사를 직접 잇고 vbgw는 빠진다. 그 뒤 녹취·통계는 장비 쪽에만 남는다 | 아무것도 모른다 |
| 그 밖(상담 호 진행 중, 에코) | 기다린다 | — |

3. **soft**(`-drain-soft`, 기본 60초): 아직 남은 봇 호(상담사 레그 없는 호)에 종료 안내를 들려준 뒤 BYE.
4. **hard**(`-drain`, 기본 120초): 상담사와 브리지된 호를 뺀 남은 호 모두 안내 후 BYE.
5. **상담사 상한**(`-drain-agent`, 기본 5분): 넘기기에 실패한 상담사 호도 안내(양쪽이 듣는다) 후 BYE.
6. 안내가 끝나면(최대 15초) 아직 남은 것은 BYE로 끊고 종료한다.

우리가 끊는 BYE에는 `Reason: SIP;cause=503;text="gateway shutdown"`이 붙는다(장비의 통화 기록용, RFC 3326). 로그: `draining: …`, `drain: rejected … bot told … agent calls handing off …`, `drain soft time: farewell to N calls`, `drain over: … after Ns`. 지표: `b2b` 통계의 DrainRejected, BotNotified, HandedOff, HandoffFailed, Farewells.

기다리는 중 신호를 한 번 더 보내면 바로 5단계(모든 호 안내 후 BYE)로 간다. `SIGINT`(Ctrl-C)는 드레인 없이 바로 끝낸다. `-drain 0`이면 SIGTERM도 그렇다.

종료 안내: `vbgw-media -farewell 파일.wav`(PCM 16비트, 모노, 8000 Hz, 15초 이하). 없거나 파일이 없으면 내장 차임(1초)을 쓴다. Mac에서 한국어 음성으로 만드는 법: `tools/make-farewell.sh`(기본 문구 "고객님, 시스템 점검으로 통화가 곧 종료됩니다. 잠시 후 다시 걸어 주시기 바랍니다. 감사합니다."). `vbgw-media`도 SIGTERM이면 새 호를 거절하고 호가 끝나기를 기다린다(`-drain`).

오케스트레이터 설정: 종료 유예(`terminationGracePeriodSeconds`, `docker stop -t`)를 `-drain-agent` + 30초 이상으로 둔다(기본값이면 5분 30초). 짧으면 안내와 BYE 전에 SIGKILL을 받는다. 상담사 호 넘기기(REFER + Replaces)는 장비·SBC가 Replaces를 받아야 한다. 받지 않으면 상담사 호는 상한까지 이어지다 안내 후 끝난다.

## 3. 재시작 절차

한 노드를 바꿀 때(버전 올림, 설정 변경):

1. 대상 노드에 SIGTERM. 앞단이 그 노드를 빼는 것을 확인한다(Kamailio: `kamcmd dispatcher.list`에서 상태가 `IP`/`DX`가 아님).
2. `vbgw_calls`가 0이 되거나 2장의 단계가 끝나 프로세스가 끝나기를 기다린다(봇 호는 보통 1분 안, 상담사 호는 넘기기에 성공하면 바로).
3. 새 프로세스를 띄운다. 같은 주소·포트로 바로 다시 연다(UDP는 대기 상태가 없고, 관리 포트는 Go가 SO_REUSEADDR를 켠다).
4. `/readyz` 200과 앞단 복귀를 확인한 뒤 다음 노드로 간다. 노드는 한 번에 하나씩 바꾼다. 남은 노드가 전체 부하를 받을 수 있어야 한다(`sizing.md`).

미디어 프로세스를 바꿀 때: vbgw에 미디어 주소를 여러 개 주었다면(`-media a,b`) 바꿀 프로세스에 mctl `drain`을 보내 새 호를 다른 프로세스로 보낸 뒤 호가 끝나면 내린다. 그냥 내리면 그 프로세스의 호는 2초 안에 다시 붙지 않을 때 양쪽 BYE로 끝난다(MCT-015). 2초 안에 다시 붙으면(같은 프로세스의 짧은 끊김) 호는 이어진다.

## 4. 앞단 구성 예 (HAA-007 랩 구성)

Kamailio dispatcher, OPTIONS 감시:

```
modparam("dispatcher", "ds_ping_method", "OPTIONS")
modparam("dispatcher", "ds_ping_interval", 5)
modparam("dispatcher", "ds_probing_mode", 1)
modparam("dispatcher", "ds_probing_threshold", 2)
modparam("dispatcher", "ds_ping_reply_codes", "class=2")
# dispatcher.list
1 sip:10.0.0.21:5060 0 0
1 sip:10.0.0.22:5060 0 0
```

드레인 중인 노드는 OPTIONS에 503으로 답하므로 감시 두 번(약 10초) 뒤 빠진다. 그 사이 새 INVITE는 503 + Retry-After를 받고, dispatcher가 `ds_next_dst`로 다른 노드에 다시 보내게 하면 잃는 호가 없다.

DNS SRV로 나눌 때: 노드마다 같은 우선순위, 가중치로 비율을 정한다. DNS는 노드를 빨리 빼지 못하므로(TTL), 드레인 중 503 + Retry-After를 받은 상대가 다음 SRV 대상으로 넘어가는지(RFC 3263 4.3) 장비별로 확인한다.

HTTP 감시(쿠버네티스 등): `readinessProbe`는 `/readyz`, `livenessProbe`는 `/healthz`. `overloaded`로 빠진 노드는 호가 줄면 스스로 돌아온다.

## 5. 잃는 것

- vbgw 프로세스가 죽으면(SIGKILL, OOM, 장비 장애): 그 노드의 진행 중 호. BYE를 못 보내므로 상대(트렁크, 상담사)는 RTP 무음 감시나 세션 타이머로 정리한다. 미디어 프로세스는 mctl이 끊긴 뒤 임대 시간(32초) 안에 포트를 반납한다.
- 드레인 시간이 지나면: 남은 호(안내 후 BYE). 상담사 호는 넘기기에 성공하면 잃지 않는다.
- 미디어 프로세스가 죽으면: 그 프로세스의 호(BYE로 끝남). 다른 미디어 프로세스의 호는 그대로.
- 봇 엔진이 죽으면: 그 엔진에 붙은 봇 호는 끝난다(`bot_lost`). 새 봇 호는 다른 엔진 주소로 간다(`-bot a,b`, 실패한 주소 30초 보류). 모든 주소가 안 되면 새 봇 호는 거절되고 봇 전용 노드는 `/readyz` 503.
- 호 상태를 다른 노드로 옮기는 기능은 없다(D-19, HA 2단계 범위).

## 검수

이 문서는 리뷰어가 확인하고, 랩 확장(S5-06: Kamailio dispatcher 뒤 vbgw 두 쌍)에서 4장의 구성을 그대로 시험한다.
