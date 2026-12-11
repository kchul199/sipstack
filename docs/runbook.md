# 운영 런북 (DOC-003)

vbgw, vbgw-media, sipproxy를 운영하는 사람이 장애 때 처음 펴는 문서다. 설치는 [quickstart.md](quickstart.md), 플래그 하나하나는 [flags.md](flags.md)를 본다. 설계 배경과 세부는 [operations-vbgw.md](operations-vbgw.md)(장 번호를 아래에 적었다)와 [operations-faults.md](operations-faults.md)에 남겨 둔다.

## 1. 구성 한눈에

| 프로세스 | 하는 일 | 상태 확인(`-admin`) | 로그 |
| --- | --- | --- | --- |
| vbgw | SIP, SDP, 호 정책, B2BUA, 트렁크 등록, CDR | `/healthz`, `/readyz`(본문이 원인), `/metrics`, 토큰이 있으면 관리 API | stderr JSON 한 줄씩. 첫 줄에 버전 |
| vbgw-media | RTP, SRTP, DTLS, 봇 엔진 연결, 녹취, 종료 안내 | `/healthz`, `/readyz`(드레인 중 503), `/metrics` | 같다 |
| sipproxy | SIP proxy, SBC, 토폴로지 은닉 | `/healthz`, `/readyz`, `/metrics` | 같다 |

- 버전: `<실행 파일> -version`, 또는 지표 `sipstack_build_info{version,commit,go}`.
- 관리 포트는 loopback이나 관리망에만 연다. `/healthz`·`/readyz`·`/metrics`는 인증이 없다.

## 2. 시작과 종료

**시작 순서**: vbgw-media → vbgw. vbgw는 시작할 때 미디어 프로세스에 최대 10초 붙어 보고, 하나도 안 되면 종료 코드 1로 끝난다. 등록 트렁크가 있으면 각 등록의 첫 200까지 `/readyz`가 503 `registration <트렁크>`다.

**종료 순서**: vbgw → (vbgw가 끝난 뒤) vbgw-media. 종료 안내는 미디어 프로세스가 틀기 때문에, 미디어가 먼저 내려가면 안내 없이 끊긴다.

| 환경 | 명령 |
| --- | --- |
| systemd | `systemctl stop vbgw vbgw-media`(이 순서로 적는다. 반대로 적으면 vbgw-media가 먼저 내려가 진행 중 호가 안내 없이 끊긴다) |
| 컨테이너 | `docker stop -t 330 vbgw && docker stop -t 30 vbgw-media`. 유예는 `-drain-agent` + 30초 이상 |
| 쿠버네티스 | `terminationGracePeriodSeconds`를 330 이상. readiness는 `/readyz`, liveness는 `/healthz` |

**드레인**(`SIGTERM` 또는 토큰을 붙인 `POST /drain`): 새 호는 503 + Retry-After, 봇 호는 봇에 마무리를 알리고, 상담사 브리지는 REFER + Replaces로 고객 쪽 장비에 넘긴다. 남은 호는 `-drain-soft`(60초), `-drain`(120초), `-drain-agent`(5분)에 단계별로 안내를 듣고 BYE를 받는다. 신호를 한 번 더 보내면 바로 마지막 단계로 간다. 자세한 단계: operations-vbgw.md 2장.

**한 노드 교체(롤링)**: ① 대상 vbgw에 SIGTERM ② 앞단이 노드를 뺐는지 확인(OPTIONS 감시면 약 10초) ③ 프로세스가 끝나면 새 버전을 띄운다 ④ `/readyz` 200과 앞단 복귀를 본 뒤 다음 노드. 한 번에 한 노드씩만 바꾸고, 남은 노드가 전체 부하를 받을 수 있어야 한다([sizing.md](sizing.md)). 미디어 프로세스만 바꿀 때는 그 vbgw-media에 SIGTERM을 보낸다. vbgw가 새 호를 다른 미디어 프로세스로 보낸다(`-media a,b`일 때).

## 3. 장애별 조치

| 증상 | 확인할 것 | 원인과 조치 |
| --- | --- | --- |
| vbgw `/readyz` 503 `no media process` | vbgw-media가 떠 있는지, vbgw 로그 `b2b: media process lost` | 미디어 프로세스를 띄운다. 2초 안에 다시 붙으면 호는 이어지고, 아니면 그 프로세스의 호는 BYE로 끝난다 |
| `/readyz` 503 `media full or draining` | `vbgw_media_busy{node}`, vbgw-media `/readyz` | 모든 미디어 프로세스가 상한이거나 드레인 중이다. 미디어 프로세스를 늘리거나 상한을 맞춘다(sizing.md) |
| `/readyz` 503 `overloaded` | `vbgw_calls`와 `-max-calls` | 진행 중 호가 상한의 90 % 이상. 호가 줄면 스스로 돌아온다. 계속되면 노드를 늘린다 |
| `/readyz` 503 `no bot engine` | vbgw-media `vbgw_bot_connect_failed_total`, `vbgw_bot_tls_failed_total` | 봇 전용 노드에서 봇 엔진에 닿는 미디어 프로세스가 없다. 봇 엔진, 주소, TLS 인증서를 확인한다 |
| 봇 호가 30초 뒤 실패, 엔진은 살아 있음 | `vbgw_bot_auth_failed_total` | 봇 토큰(`VBGW_BOT_TOKEN`)이 틀렸다. TCP 확인은 통과하므로 `/readyz`는 200이다 |
| 통화 중 봇 호가 끝남 | CDR `cause=bot_lost`, `vbgw_bot_lost_total` | 봇 엔진이 끊었다. `-bot-lost`가 있으면 상담사로 넘어간다. 엔진을 여러 개 주면(`-bot a,b`) 새 호는 살아 있는 쪽으로 간다 |
| 등록 트렁크로 호가 안 옴 | `vbgw_registered{trunk}` 0, 로그 `registration: failed`(code, retry_in) | 401·403이면 계정, 503이면 PBX 상태. 첫 성공 뒤의 실패는 `/readyz`를 바꾸지 않으므로 지표로 경보한다. FreeSWITCH는 기동 중 `503` + `Retry-After: 300`을 주고 vbgw는 그대로 5분 기다린다 |
| TLS 호가 실패 | `sip_tls_handshake_failed_total{reason}`(expired, ca, name) | 상대 인증서 문제. `name`이면 SIP 도메인과 SAN이 다르다 |
| 우리 인증서 만료 임박 | 로그 경고(하루 한 번), `sip_tls_cert_expiry_seconds` | 5장의 인증서 교체 |
| 브라우저 호가 끊김 | CDR `cause=media_lost`, BYE의 `Reason: SIP;cause=488;text="dtls <원인>"`, `vbgw_media_dtls_handshakes_total{result}`, `vbgw_dtls_failed_calls_total` | `timeout`: 브라우저와 UDP가 안 통한다(방화벽, `-media-ip`). `fingerprint`: SDP를 바꾸는 장비가 중간에 있다. `limit`: `-dtls-max-handshakes`를 올린다 |
| 연결은 되는데 소리 없음, 30초 뒤 끊김 | CDR `cause=media_lost`, 로그 `no media on` | 상대 RTP가 오지 않는다. RTP 포트 범위 방화벽, 상대 NAT, SDP 주소 |
| SRTP 호 잡음·끊김 | `vbgw_media_srtp_auth_failed_total`, `vbgw_media_srtp_replayed_total`, `vbgw_srtp_rekey_failed_total`(재키가 거절되면 이전 키로 한도까지 간다) | 키가 맞지 않거나 패킷이 조작됐다. 상대 장비의 SRTP 설정 |
| CDR이 안 쌓임 | `cdr_*` 쓰기 실패·버림 지표 | 디스크가 찼거나 권한(`/var/lib/sipstack/cdr`의 주인). 큐가 넘친 레코드는 버리고 센다 |
| 녹취가 안 됨 | `vbgw_media_record_no_space_total`, `vbgw_media_record_failed_total` | `-record-min-free`(기본 1 GiB) 아래다. 오래된 녹취는 운영자가 지운다 |
| vbgw `/healthz` 503, 곧 종료 코드 3 | 로그의 `event panic:` 줄(메시지 해시, 출발지, 스택) | 1분에 panic이 `-fatal-panics`(20)회를 넘었다. 감시자가 다시 띄운다. 같은 출발지면 앞단에서 막고, 로그를 개발팀에 넘긴다 |
| 프로세스가 사라짐(OOM, 런타임 오류) | `journalctl -u <단위>`, 컨테이너 종료 코드 | 재시작 정책으로 다시 뜬다. 그 노드의 진행 중 호는 잃는다(상대 타이머가 정리). 재시작 직후 로그를 모아 개발팀에 넘긴다 |

**잃는 것(설계상)**: vbgw가 죽으면 그 노드의 진행 중 호, 미디어 프로세스가 죽으면 그 프로세스의 호, 봇 엔진이 죽으면 그 엔진의 봇 호. 호를 다른 노드로 옮기는 기능은 없다(D-19). operations-vbgw.md 5장.

## 4. 감시와 경보 (제안 값)

| 지표 | 경보 | 뜻 |
| --- | --- | --- |
| `/readyz`가 2분 넘게 503 | 경고 | 원인은 본문(3장) |
| `vbgw_media_up` 감소 | 경고 | 미디어 프로세스를 잃었다 |
| `vbgw_registered{trunk}` 0이 5분 | 위험 | 그 트렁크로 호가 오지 않는다 |
| `sip_tls_cert_expiry_seconds` < 14일 | 경고 | 인증서 교체 |
| `vbgw_media_dtls_cert_expiry_seconds` < 3일 | 경고 | 그 vbgw-media를 롤링 재시작(DTLS 인증서는 시작할 때 30일짜리로 만든다) |
| `vbgw_bot_connect_failed_total`, `vbgw_bot_lost_total` 증가율 | 경고 | 봇 엔진 상태 |
| `vbgw_media_dtls_handshakes_total{result!="ok"}` 비율 > 5 % | 경고 | 브라우저 경로 |
| `cdr_*` 쓰기 실패·버림 증가 | 위험 | CDR 손실 |
| `go_goroutines`, `process_open_fds`가 호 수와 따로 계속 늘어남 | 경고 | 누수 의심([soak.md](soak.md)) |

값은 출발점이다. 운영하며 고친다.

## 5. 키, 토큰, 인증서 교체

| 대상 | 방법 | 끊김 |
| --- | --- | --- |
| SIP TLS 인증서(`-tls-cert`, `-tls-key`) | 파일을 바꾸고 SIGHUP 또는 `POST /reload`(결과가 항목별로 온다) | 없음. 새 연결부터 새 인증서 |
| 봇 엔진 클라이언트 인증서(`-bot-cert`) | 파일을 바꾸고 vbgw-media에 SIGHUP | 없음. 다음 세션부터 |
| SBC 규칙(`-sbc-rules`) | 파일을 바꾸고 SIGHUP 또는 `POST /reload`. 틀린 파일이면 옛 규칙을 쓴다 | 없음 |
| 은닉 키(sipproxy `-hide-key`) | 세 단계: ① 모든 노드 "옛 키, 새 키"로 다시 읽기 ② 모두 끝나면 "새 키, 옛 키" ③ 가장 긴 호 시간 뒤 옛 줄 삭제. operations-vbgw.md 1-3장 | 단계를 건너뛰면 대화 안 요청이 403 |
| 관리 토큰(`VBGW_ADMIN_TOKEN`, `SIPPROXY_ADMIN_TOKEN`), 미디어 토큰(`VBGW_MEDIA_TOKEN`), CDR 훅 토큰 | env 파일을 바꾸고 2장의 롤링 교체. 미디어 토큰은 vbgw와 vbgw-media가 같아야 하므로 같은 노드의 두 프로세스를 함께 바꾼다 | 드레인 범위 |
| 등록 비밀번호(`password_env`) | env 파일을 바꾸고 롤링 교체 | 드레인 범위 |
| SDES SRTP 키 | 할 일 없음. 레그마다 새로 만들고, 수명 90 %에서 re-INVITE로 바꾼다(SRT-026) | 없음 |
| DTLS 인증서 | 할 일 없음. 미디어 프로세스가 시작할 때 만든다(30일). 30일보다 오래 띄우지 않는다(롤링 교체 주기) | 없음 |

## 6. 로그 읽기

- 한 줄이 JSON 하나다. `module`(main, media, stack, transport, b2b, admin …), `call_id`, `branch`, `shard`가 있다.
- 번호, URI 사용자부, 토큰, 키는 로그·지표·CDR에 그대로 남지 않는다([log-sanitizing.md](log-sanitizing.md)). 원번호가 필요하면 CDR `-cdr-raw-numbers`(개인정보, 운영 정책을 따른다).
- 시작·연결·드레인 줄은 `-log off`여도 나온다. `-log debug`는 가린 메시지 덤프까지 쓰므로 장애를 볼 때만 잠깐 켠다.
- 호 하나를 따라갈 때: CDR의 `call_id`로 vbgw 로그를 찾고, 같은 호의 `b_call_ids`로 B 레그를 찾는다.
