# mctl v0: 시그널링 ↔ 미디어 제어 프로토콜 (초안)

작성 2026-12-02 (S1-10). 구조와 장애 처리는 `media-process.md`, 요구사항은 `requirements/m4.md` 11.7(MCT). 구현 패키지 `mctl`(표준 라이브러리만, 양쪽 프로세스가 쓴다).

상태: **v0 승인 (2026-12-02, D-30).**

## 1. 전송

- 스트림 소켓 하나. 기본은 유닉스 소켓(`/run/vbgw/media-<n>.sock`), 또는 TCP `127.0.0.1:<포트>`. 미디어가 듣고 시그널링이 건다.
- 프레임: **4바이트 빅엔디언 길이 + UTF-8 JSON 객체 하나.** 길이는 본문 바이트 수이고 1 이상 65536 이하다. 넘거나 JSON이 아니면 연결을 끊는다(MCT-002).
- 한 연결 안에서 메시지 순서는 보낸 순서 그대로다(스트림 소켓).

## 2. 봉투

```json
{"t":"cmd","id":42,"op":"alloc","call":"c-3-1017","a":{...}}
{"t":"res","id":42,"ok":true,"a":{...}}
{"t":"res","id":42,"ok":false,"err":{"code":"no_ports","msg":"range exhausted"}}
{"t":"evt","seq":981,"op":"dtmf","call":"c-3-1017","a":{...}}
```

| 필드 | 뜻 |
| --- | --- |
| `t` | `hello`, `cmd`, `res`, `evt`, `ping`, `pong` |
| `id` | 명령 번호. 보내는 쪽이 연결마다 1부터 늘린다. 응답은 같은 `id` |
| `op` | 명령·이벤트 이름 |
| `call` | mctl 호 ID(`c-<세대>-<일련번호>`). SIP Call-ID가 아니다 |
| `seq` | 이벤트 번호. 미디어가 연결마다 1부터 늘린다(중복·누락 확인용) |
| `a` | 인자·결과 |
| `err.code` | 4장 표 |

모르는 필드는 무시한다. 모르는 `op`의 명령에는 `err.code = "unknown_op"`로 답한다.

## 3. 연결 시작과 유지

1. 시그널링 → `{"t":"hello","v":"0.1","role":"signal","node":"sig-a","epoch":3,"token":"…"}`
2. 미디어 → `{"t":"hello","v":"0.1","role":"media","node":"med-1","epoch":7,"ports":[20000,29999],"addr":"10.0.0.5","calls":12,"draining":false}`
3. 주 버전이 다르면 받은 쪽이 `{"t":"res","id":0,"ok":false,"err":{"code":"version"}}`를 보내고 끊는다(MCT-003). 다른 호스트 연결이면 미디어가 `token`을 상수 시간 비교한다(MCT-013).
4. 시그널링이 `sync`를 보낸다(5장).

**세대(epoch)**: 프로세스가 시작할 때마다 바뀌는 수(시작 시각 기반, 단조 증가). 상대 세대가 바뀌었으면 옛 세대의 호는 모두 없는 것으로 본다(MCT-010).

**하트비트**: 양쪽이 1초마다 `{"t":"ping"}`, 받은 쪽은 `{"t":"pong"}`. 3초 동안 어떤 메시지도 못 받으면 상대가 죽은 것으로 보고 끊는다(MCT-008).

## 4. 오류 코드

| code | 뜻 | 시그널링의 기본 처리 |
| --- | --- | --- |
| `bad_args` | 인자 틀림 | 프로그램 결함. 호 거절 500 |
| `unknown_call` | 호 ID 없음 | 이미 정리됨. 무시 |
| `stale_epoch` | 옛 세대의 호 ID | 무시, 셈 |
| `no_ports` | 포트 없음 | 다음 미디어, 없으면 503 |
| `draining` | 드레인 중 | 다음 미디어, 없으면 503 |
| `limit` | 호 수 상한 | 다음 미디어, 없으면 503 |
| `bot_unavailable` | 봇 엔진 연결 실패 | 정책(기본 503) |
| `codec` | 코덱 조합 불가(브리지) | B2BUA 실패 488 |
| `version` | 주 버전 불일치 | 연결 끊음 |
| `unknown_op` | 모르는 명령 | 프로그램 결함 |

## 5. 명령 (시그널링 → 미디어)

명령은 멱등이다. 같은 `call`에 같은 인자로 다시 보내면 같은 결과를 돌려준다(MCT-005). 응답 제한 시간은 500 ms, `start`만 봇 연결 때문에 3.5초다(MCT-004).

| op | 인자 `a` | 결과 `a` | 동작 |
| --- | --- | --- | --- |
| `alloc` | `codecs`(`["PCMU","PCMA","telephone-event"]`) | `addr`, `rtp`, `rtcp` | 포트 쌍 임대(32초). 이미 있으면 같은 포트를 주고, `start` 전이면 임대를 다시 32초로 늘린다. 시그널링은 벨이 울리는 동안 10초마다 다시 보낸다(랩 20261202-101859: 34.6초 벨에 임대 만료) |
| `start` | `remote`(`"ip:port"`), `rtcp_remote`, `pt`, `dtmf_pt`, `ptime`, `direction`, `latch`, `rx_timeout_s`, `bot`(봇 `start` 필드, `vbgw-protocol.md` 2.1), `mode`(`bot`, `bridge_only`) | 없음 | 세션 시작, 수신 시작, 송신 보류. `mode=bot`이면 봇 연결 후 응답 |
| `send` | `on`(bool) | 없음 | 송신 시작·정지(ACK 뒤 시작) |
| `update` | `remote`, `rtcp_remote`, `pt`, `dtmf_pt`, `direction` | 없음 | re-INVITE·UPDATE 결과 반영(hold 포함) |
| `dtmf` | `digits`, `duration_ms` | 없음 | 상대에게 RFC 4733 DTMF |
| `bridge` | `peer`(다른 호 ID) | 없음 | 두 세션 앵커링. 봇 세션이 있으면 `transfer_result{ok:true}` 다음 `end{bridged}`로 닫는다(순서는 미디어가 보장한다. 시그널링이 따로 보내면 명령이 다른 고루틴에서 돌아 순서가 바뀐다) |
| `unbridge` | 없음 | 없음 | 브리지 해제 |
| `record` | `on` | `file`(`<호 ID>.wav`), 끌 때 `seconds` | 그 호의 브리지를 두 채널 WAV(8 kHz 16비트, 채널 1 이 호 쪽, 채널 2 상대)로 `vbgw-media -record-dir`에 녹취. 브리지 전에 켜면 브리지 때 시작, 브리지가 풀리거나 호가 끝나면 닫힌다. 녹취가 느려도 중계는 막히지 않는다(큐 2초, 넘치면 버리고 셈). 디렉터리를 주지 않았으면 `bad_args`. 파일 이름은 mctl 호 ID라 번호가 들어가지 않는다(vbgw 로그 `b2b: recording`이 호와 잇는다) |
| `release` | `reason`(봇 `end.reason`, 기본 `caller_hangup`), `sip_code` | `stats`(세션 통계 요약) | 봇에 `end`, 세션 정리, 포트 반납. 없는 호면 `ok`(멱등) |
| `sync` | `calls`(시그널링이 아는 이 미디어의 호 ID 목록) | `calls`(미디어가 가진 목록) | 미디어는 시그널링 목록에 없는 호를 정리한다. 시그널링은 응답 목록에 없는 호에 BYE(MCT-010) |
| `shutdown` | `deadline_ms` | `bot`(봇 세션이 있었는가) | 드레인: 그 호의 봇에 `shutdown` 예고(봇 규격 0.3) |
| `farewell` | 없음 | `duration_ms` | 드레인 시간이 지났을 때: 봇 세션을 `end{gateway_shutdown}`으로 닫고 브리지를 풀고 종료 안내(`vbgw-media -farewell`, 없으면 내장 차임)를 재생한다. 시그널링은 `duration_ms` 뒤 BYE |
| `drain` | `on` | 없음 | 새 `alloc` 거부 |
| `stats` | 없음 | 호 수, 포트 사용, 봇 세션 수 | 배정과 지표용 |

## 6. 이벤트 (미디어 → 시그널링)

| op | `a` | 시그널링의 처리 |
| --- | --- | --- |
| `dtmf` | `digit`, `duration_ms` | 앱 이벤트(B2BUA 중계는 미디어가 직접 한다) |
| `rx_silence` | `seconds` | D-14: BYE, 사유 `rx_timeout` |
| `bot_transfer` | `target`, `mode`, `headers` | REFER 또는 B2BUA 실행, 결과를 `transfer_result` 명령으로 회신 |
| `bot_hangup` | `reason` | BYE |
| `bot_lost` | `cause` | 정책(VBG-010) |
| `rtcp` | `loss`, `jitter_ms`, `rtt_ms` | 지표 |
| `released` | `reason`, `stats` | 미디어가 스스로 정리한 호(임대 만료 등). 시그널링도 정리한다: 응답 전이면 B 레그 CANCEL과 A 503, 응답 뒤면 양쪽 BYE |

봇 결과를 미디어에 돌려주는 명령 하나를 더 둔다: `transfer_result`(`ok`, `sip_code`, `reason`) → 미디어가 봇에 전달.

`start`의 `mode=bot`은 미디어 프로세스에 봇 엔진이 설정되어 있어야 한다(`vbgw-media -bot ws://… 또는 grpc://…`). 없거나 3초 안에 연결과 봇 `start` 전송이 끝나지 않으면 `bot_unavailable`, 토큰이 거부되면 `auth`로 답한다. 시그널링은 그때 503으로 거절한다(VBG-010 기본 정책).

## 7. 예

```
→ {"t":"cmd","id":1,"op":"alloc","call":"c-3-1","a":{"codecs":["PCMU","PCMA","telephone-event"]}}
← {"t":"res","id":1,"ok":true,"a":{"addr":"10.0.0.5","rtp":20000,"rtcp":20001}}
→ {"t":"cmd","id":2,"op":"start","call":"c-3-1","a":{"remote":"10.0.0.9:4000","pt":0,"dtmf_pt":101,"ptime":20,"direction":"sendrecv","rx_timeout_s":30,"mode":"bot","bot":{"direction":"inbound","to":"1588xxxx","privacy":true}}}
← {"t":"res","id":2,"ok":true}
→ {"t":"cmd","id":3,"op":"send","call":"c-3-1","a":{"on":true}}
← {"t":"res","id":3,"ok":true}
← {"t":"evt","seq":1,"op":"dtmf","call":"c-3-1","a":{"digit":"1","duration_ms":100}}
← {"t":"evt","seq":2,"op":"bot_hangup","call":"c-3-1","a":{"reason":"done"}}
→ {"t":"cmd","id":4,"op":"release","call":"c-3-1","a":{"reason":"bot_hangup"}}
← {"t":"res","id":4,"ok":true,"a":{"stats":{"rx":1500,"tx":1490,"lost":0}}}
```

## 8. 버전

`hello.v`는 `"0.<부>"`. 부 버전은 필드·명령을 더할 때 올린다. 모르는 필드는 무시, 모르는 명령은 `unknown_op`. 의미가 바뀌면 주 버전을 올린다. 두 프로세스는 같은 저장소에서 함께 빌드하므로 주 버전이 다른 조합은 배포 실수로 보고 연결을 거부한다.
