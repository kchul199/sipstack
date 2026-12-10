# M3 실장비 시험 절차서 (IP-PBX, 수신 호 1건)

작성 2026-12-01. 대상: M3 게이트 열린 조건 1번(`m3-gate.md` 5장) "실장비 호 1건과 증빙(로그, 패킷 캡처)".
방향은 **장비 → 우리 스택**(콜봇 인바운드와 같은 흐름)이다. 우리 쪽은 `cmd/echobot`이 받아서 톤과 에코, DTMF 되돌림으로 응답한다.
이 절차는 사용자가 장비 앞에서 실행한다. 도구는 모두 `test/field/`에 있다.
**장비가 아직 없으면 8장의 로컬 Asterisk 랩(Mac, Docker)으로 같은 시험을 한다. SBC 를 끼운 구성은 9장.** 2~7장은 실장비 기준이고, 랩은 `lab/up.sh`와 `lab/down.sh`가 그 역할을 대신한다.

## 1. 합격 기준

| 구분 | 기준 | 확인 방법 |
| --- | --- | --- |
| 호 설정 | INVITE 수신, 200 OK, ACK, BYE 로 정상 종료. 200 재전송 0회 | 자동(`summary.txt` 1장, 6장) |
| 미디어 | G.711(PCMU 또는 PCMA) 양방향 RTP, 손실 1% 미만 | 자동(3장) |
| 10.4-1 | 협상된 코덱과 ptime, 에코가 들린다 | 자동(에코 일치율)과 청취 |
| 10.4-2 | 시작 직후 톤 1초, 누른 DTMF 가 되돌아온다 | 자동(톤, DTMF)과 청취 |
| 10.4-3 | hold 와 재개 뒤 소리가 멈췄다 돌아온다 | 자동(hold re-INVITE, RTP 공백)과 청취 |
| 10.4-4 | 장비 RTP 가 SDP 가 광고한 주소와 포트에서 온다 | 자동 |
| Session Timer | 협상 간격의 절반 뒤 갱신 요청이 오가고 통화가 유지된다 | 자동(4장) |
| 종료 | 장비가 끊을 때와 우리가 끊을 때 모두 BYE/200 으로 정리된다 | 자동과 2차 시험 |

10.4-5(TCP 끊김과 재연결, 연결 수 한도)와 TCP-007, 014, 015, LIM-002, LIM-003은 UDP 트렁크 1건 시험과 별도다. 이번에 하지 않으면 증빙 양식에 "미실시"로 적는다.

## 2. 준비물과 전제

- 장비와 IP 로 통하는 Mac (이 컴퓨터). 장비가 이 Mac 의 UDP 5090 과 RTP 40000-40099 로 보낼 수 있어야 한다.
- 장비에 트렁크를 만들 권한과 전화기(또는 소프트폰) 한 대. 소리를 직접 들을 수 있어야 한다.
- `go`, `python3`, `tcpdump`, `curl`(macOS 기본 + `brew install go`).
- **등록 없는 IP 트렁크만 지원한다.** 장비가 우리에게 REGISTER 를 요구하는 방식은 안 된다(결정 D-13, REG 미구현). 인증 챌린지도 없는 구성으로 한다.

## 3. 장비 쪽 설정

장비 종류와 상관없이 다음을 맞춘다. 용어는 장비마다 다르다.

| 항목 | 값 | 이유 |
| --- | --- | --- |
| SIP 트렁크 목적지 | `<OUR_IP>:5090`, UDP | echobot 은 UDP 만 받는다 |
| 인증/등록 | 없음, IP 기반 | echobot 은 인바운드 인증을 켜지 않고 `-trusted-peers`(IP 허용 목록)만 쓴다 |
| 코덱 | PCMU, PCMA 만 허용 (G.729, G.722, Opus 제외) | 코덱 지원 범위. 안 맞으면 488 |
| DTMF | RFC 4733(= RFC 2833, telephone-event) | INFO 와 인밴드는 미지원(RFC 점검 G6) |
| 미디어 | direct media/ reinvite-to-endpoint 끔, 장비 경유 | 단말이 아니라 장비가 우리와 RTP 를 주고받게 한다 |
| 첫 INVITE | SDP 포함(early offer) | delayed offer 는 두 번째 시험으로 미룬다 |
| 에코용 번호 | 예: 7000 → 위 트렁크로 발신 | 전화기에서 누를 번호 |
| Session Timer | 장비 설정 그대로 두고 값만 기록 | 간격과 refresher 가 시험 결과를 좌우한다 |
| 100rel | 기본값으로 두고 값만 기록. 필수(required)면 PRACK 시험이 된다 | 결과에 영향 |
| 장비 SIP 로그 | 시험 시간대의 SIP 디버그 로그 또는 CDR 를 따로 보관 | 장비 쪽 증빙 |

Asterisk(PJSIP) 예시 (다른 장비는 같은 항목을 찾아 맞춘다):

```ini
; pjsip.conf
[echobot]
type=endpoint
transport=transport-udp
context=internal
disallow=all
allow=ulaw,alaw
direct_media=no
dtmf_mode=rfc4733
rtp_symmetric=yes
aors=echobot
[echobot]
type=aor
contact=sip:OUR_IP:5090
[echobot]
type=identify
endpoint=echobot
match=OUR_IP
; extensions.conf
exten => 7000,1,Dial(PJSIP/echo@echobot,30)
```

## 4. 시험 순서

모든 명령은 `sipstack/test/field/`에서 실행한다. 터미널 3개를 쓴다.

### 4.1 한 번만 (5분)

```bash
cd sipstack/test/field
cp env.sh.example env.sh      # PBX_IP, OUR_IP, IFACE 를 채운다. 나머지는 기본값으로 시작
./preflight.sh                # [FAIL] 이 없을 때까지 고친다
```

`SESSION_EXPIRES=120s`로 두면 통화를 3분 이상 유지해야 갱신이 보인다. 갱신을 보지 않을 첫 시도는 `0`으로 시작해도 된다.

### 4.2 1차 시험: 장비가 끊는 통화 (약 10분)

| 순서 | 터미널 | 할 일 |
| --- | --- | --- |
| 1 | 1 | `./run.sh` — echobot 실행. "echobot 실행 중"이 나오면 준비 완료 |
| 2 | 2 | `./capture.sh` — sudo 암호 입력. 캡처 시작 |
| 3 | 3 | `./watch.sh` — 로그를 실시간으로 본다(선택) |
| 4 | 전화기 | 에코 번호(7000)로 건다 |
| 5 | 전화기 | **0~2초**: 응답 직후 440Hz 톤이 1초 들리는지 확인 |
| 6 | 전화기 | **2~12초**: "하나, 둘, 셋"을 말한다. 약 0.2~0.4초 늦게 자기 목소리가 들리는지 확인 |
| 7 | 전화기 | **12~20초**: 숫자 키 `1 2 3 #`을 1초 간격으로 누른다. 키 소리가 되돌아오는지 확인 |
| 8 | 전화기 | **20~35초**: hold 를 누른다(소리가 멈춤). 10초 뒤 재개한다(소리가 돌아옴). 장비에 음악 대기가 있으면 그 소리도 기록 |
| 9 | 전화기 | **35초~**: 통화를 유지한다. `SESSION_EXPIRES`의 절반 + 30초 이상(120s 이면 약 1분 30초 이후)이 지나고, 가능하면 간격 전체(2분)를 넘긴다. 가끔 말한다 |
| 10 | 전화기 | 전화기에서 끊는다(장비가 BYE 를 보냄) |
| 11 | 2 | `Ctrl-C` — 캡처 종료 |
| 12 | 1 | `Ctrl-C` — echobot 종료 |
| 13 | 1 | `./collect.sh finish` — 요약, 증빙 양식, 해시 생성 |

중간에 `./collect.sh snap 이름`으로 지표를 저장할 수 있다(예: 갱신 직후).

### 4.3 2차 시험: 우리가 끊는 통화 (약 3분)

`./run.sh`, `./capture.sh`를 다시 실행하고 통화를 건 뒤, 10초 후 터미널 1에서 `Ctrl-C`를 누른다. echobot 이 남은 통화에 BYE 를 보내고 정리한다. 캡처를 멈추고 `./collect.sh finish`를 실행한다. 이 증빙은 별도 폴더(`evidence/<시각>/`)에 남는다.

### 4.4 선택: delayed offer 와 100rel

장비 설정을 "SDP 없는 INVITE"(late offer) 또는 100rel 필수로 바꾸고 4.2 를 짧게(1분) 반복한다. 우리 스택은 OAN-007, PRK 로 처리하도록 되어 있지만 실장비에서는 처음이다. 결과는 별도 폴더로 남는다.

## 5. 증빙 폴더

`evidence/<시각>/`(최근 것은 `evidence/latest`)에 다음이 생긴다.

| 파일 | 내용 | 공유 |
| --- | --- | --- |
| `capture.pcap` | SIP 와 RTP 원본. 통화 음성과 실제 전화번호 포함 | **이 컴퓨터에만** |
| `echobot.log.jsonl` | 로그. 메시지 덤프는 마스킹되지만 `call_id`, 주소 필드에 실제 값이 있을 수 있다 | 이 컴퓨터에만 |
| `echobot.stats.jsonl`, `metrics-*.txt` | 통계와 지표(숫자만) | 가능 |
| `run-info.txt`, `env.sh.used` | 실행 시각, 빌드 해시, 설정 | 이 컴퓨터에만(주소 포함) |
| `summary.txt` | 자동 요약. 주소는 역할(US, PBX, OTHER)로만 표시, 번호 없음 | **가능** |
| `EVIDENCE.md` | 증빙 양식(자동 요약 포함). 빈칸은 사람이 채운다 | 채운 뒤 가능(장비 모델은 써도 된다) |
| `SHA256SUMS` | 파일별 해시. 증빙이 시험 뒤 바뀌지 않았음을 보인다 | 가능 |

고객 개인정보 규칙: 프로젝트와 Claude 에는 `summary.txt` 내용이나 채운 `EVIDENCE.md`만 올린다. pcap 과 로그를 그대로 붙이지 않는다. 다른 파일을 공유해야 하면 `tools/sanitize_check.py`를 먼저 돌리고 `docs/log-sanitizing.md`의 치환 절차를 따른다. `collect.sh finish`는 `summary.txt`를 이 도구로 한 번 점검한다.

`.gitignore`에 `test/field/env.sh`와 `test/field/evidence/`를 넣는다(pcap 이 저장소에 들어가면 안 된다).

## 6. 결과 해석과 실패 분류

`summary.txt`의 6장 자동 판정에서 `[FAIL]`은 시험 불성립, `[CHECK]`는 원인을 보고 판단하는 항목이다.

| 증상 | 먼저 볼 곳 | 가능한 원인과 조치 |
| --- | --- | --- |
| 장비에서 발신 실패, echobot 로그에 INVITE 없음 | `summary.txt` 1장에 INVITE 가 있는가 | 없음 → 경로, 방화벽(macOS "수신 연결 허용"), 장비의 트렁크 목적지. 있는데 우리가 응답 안 함 → `-trusted-peers`의 장비 IP 가 INVITE 출발지와 다름(이중화 장비, SBC) |
| 488 Not Acceptable | 1장의 SDP 줄 | 장비가 PCMU/PCMA 를 제안하지 않음, 또는 미디어 주소 검사 실패(멀티캐스트, 1024 미만 포트, REL 검수 S2). 장비 코덱 설정 |
| 연결되지만 무음 | 3장 | 수신 0 → 장비가 보내는 주소가 다르다(SDP 의 c= 가 사설 주소, NAT). 송신 0 → ACK 가 안 옴 또는 우리 SDP 주소(`OUR_IP`)로 장비가 못 보냄 |
| RTP 소스 불일치 `[CHECK]` | 3장 소스 일치 줄 | 장비가 SDP 와 다른 주소/포트로 보냄. 기본(`LatchDrop`)은 이 패킷을 버린다. 결과를 기록하고 latching(M4)을 앞당길지 판단 |
| 200 OK 재전송 `[CHECK]` | 1장 | ACK 가 늦거나 유실. 장비가 Record-Route/Contact 포트로 ACK 를 보내는지, 방화벽 확인 |
| 약 30초 뒤 우리가 BYE | 5장 로그, 통계 | 장비가 무음 구간에 RTP 를 안 보냄(VAD/CN). RFC 점검 D1과 같은 증상이다. 장비의 무음 억제를 끄고 재시험, 결과를 기록 |
| 갱신 시점에 끊김 | 4장 | 장비의 Min-SE 가 우리 값보다 큼, 장비가 UPDATE 를 허용하지 않음(Allow 에 없음)이라 우리가 갱신하지 못하는 구성(`m3-gate.md` 6장 첫 항목) |
| DTMF 가 안 돌아옴 | 3장 DTMF 줄 | 수신 없음 → 장비 DTMF 모드가 INFO 나 인밴드(RFC 4733 으로 변경). 수신은 있으나 송신 없음 → 우리 결함 후보 |
| hold 후 소리가 안 돌아옴 | 4장 re-INVITE 줄 | 재개 re-INVITE 의 SDP 방향(sendrecv 인가), SDP 없는 re-INVITE(OAN-007)인가 |
| 장비가 `Require: 100rel` | 1장 Require 줄 | PRK 경로. `summary.txt`에서 PRACK 이 보이는지, 아니면 별도로 4.4 시험 |

결함이 나오면 `summary.txt`와 증상만 가져온다. 코드 수정과 단위 시험은 그 결과로 진행한다.

## 7. 끝난 뒤

1. `EVIDENCE.md`의 빈칸(장비 모델과 버전, 장비 설정 요약, 사람 확인 결과 O/X, 판정)을 채운다.
2. `summary.txt`와 채운 `EVIDENCE.md`를 프로젝트에 올린다. 그 내용으로 `m3-gate.md`의 5장 조건 1 과 4장 성공 기준표의 "대상 PBX/SBC와 G.711 양방향 통화" 행을 갱신한다.
3. `[CHECK]`로 남은 항목은 이월 목록(M4)이나 결함으로 분류한다.
4. 시험에 쓴 소스 상태(git 해시 또는 `echobot sha256`)가 `EVIDENCE.md`에 남는다. 시험 뒤 코드를 바꾸면 증빙의 해시와 달라지므로 새 시험이 필요하다.

## 8. 장비가 없을 때: 로컬 Asterisk 랩 (Mac, Docker)

### 8.1 무엇이고 어디까지 말해 주는가

Mac 안의 Docker 가상 네트워크에 Asterisk(PBX)와 echobot 을 올리고, Mac 의 소프트폰이 Asterisk 에 등록해 7000 번으로 건다. Asterisk 가 트렁크로 echobot 에 INVITE 를 보낸다. 캡처는 Asterisk 와 같은 네트워크 공간에서 echobot 구간만 뜬다. 같은 `collect.sh`와 분석기가 요약을 만든다.

- 얻는 것: 우리가 만들지 않은 SIP 구현(Asterisk)과의 상호운용 증거. 헤더 해석, SDP, Session Timer, hold 의 결함을 드러낸다.
- 얻지 못하는 것: 상용 PBX/SBC 의 특성, NAT, 지연, 손실, 장비별 설정 차이. 같은 호스트 안의 가상 네트워크다.
- 게이트 조건 1(`m3-gate.md`)을 이 랩으로 닫을지는 판단 사항이다. 권장은 랩으로 결함을 먼저 모두 걸러 낸 뒤, 상용 장비 1건은 M4 착수 전에 확인하는 것이다. 증빙 양식(`EVIDENCE.md`)의 "장비 종류"에는 "Asterisk(Docker 랩)"으로 적어 구분한다.

```text
소프트폰(Mac) --UDP 5060--> [asterisk 172.29.77.10] --UDP 5090--> [echobot 172.29.77.20]
                                   ^ sniffer: echobot 구간을 capture.pcap 으로 저장
```

### 8.2 준비물

- OrbStack 또는 Docker Desktop (실행 중). Mac 에 이미 OrbStack 이 있으면 그대로 쓴다.
- 소프트폰 1개: Linphone, Zoiper, Telephone 등 무료 앱.
- **헤드셋.** 에코 시험이라 스피커로 들으면 마이크로 다시 들어가 하울링이 난다.
- 인터넷 연결: 처음 한 번 이미지(`andrius/asterisk`, `nicolaka/netshoot`, `golang`, `alpine`)를 받는다. 이미지 받기는 Docker 데몬이 하므로 사내 프록시를 통과하지만, 컨테이너 안에서 외부에 접속하는 빌드 단계는 쓰지 않는다.

### 8.3 순서

```bash
cd sipstack/test/field/lab
./up.sh          # 빌드, 기동, 캡처 시작. 소프트폰이 다른 기기면 LAB_EXTERNAL_IP=<이 Mac 의 LAN IP> ./up.sh
```

1. `up.sh`가 끝나면 소프트폰 설정이 화면에 나온다(서버 `127.0.0.1`, 포트 5060, UDP, 사용자 1001, 비밀번호 `lab1001pw`, 코덱 PCMU/PCMA 만, DTMF RFC 2833, STUN/ICE 끔). 등록이 되면 준비 완료다.
2. 4.2 의 5~10 단계를 그대로 한다. 전화기 자리가 소프트폰이고 번호는 7000 이다(톤, 에코, DTMF, hold, 2분 이상 유지, 끊기).
3. 끝나면 `./down.sh`. 캡처를 닫고 로그를 모은 뒤 랩을 내리고 `summary.txt`와 `EVIDENCE.md`를 만든다. 증빙은 `test/field/evidence/<시각>/`에 생긴다.
4. 우리 쪽에서 끊는 2차 시험: `./up.sh` 후 7000 으로 걸고 10초 뒤 `docker stop fieldlab-echobot` 을 실행한다(echobot 이 BYE 를 보낸다). 그다음 `./down.sh`.

랩의 증빙에는 `asterisk.log`(PBX 쪽 기록)가 더 있다. 5장과 같이 pcap 과 로그는 이 컴퓨터에만 둔다.

### 8.4 문제 해결

| 증상 | 확인 |
| --- | --- |
| `up.sh`가 docker 데몬에 연결 못 함 | OrbStack 또는 Docker Desktop 을 켠다 |
| 빌드 중 `certificate verify failed` | 사내 프록시가 인증서를 바꿔치기해서 컨테이너 안의 `apk`, `go get` 같은 외부 접속이 실패한다. 이 랩은 컨테이너 안에서 외부 접속을 하지 않도록 만들어져 있다. 이 오류가 다시 보이면 어느 줄인지 알려 달라 |
| 이미지 받기 실패 | 네트워크, 사내 프록시. Apple Silicon 에서 `no matching manifest` 가 나오면 `docker-compose.yml`의 asterisk 에 `platform: linux/amd64` 를 넣는다 |
| 5060 포트가 이미 사용 중 | 소프트폰이나 다른 SIP 앱이 같은 Mac 에서 5060 을 쓰고 있다. 닫거나 `docker-compose.yml`의 매핑을 `5062:5060/udp`로 바꾸고 소프트폰 포트도 맞춘다 |
| 소프트폰 등록 실패 | `docker exec fieldlab-asterisk asterisk -rx "pjsip show endpoints"`, `... -rx "pjsip set logger on"` 후 `docker logs -f fieldlab-asterisk` |
| 7000 이 연결되지만 무음 | 소프트폰 코덱이 PCMU/PCMA 인지, `LAB_EXTERNAL_IP`가 소프트폰이 닿는 주소인지 |
| 7000 이 바로 끊김(503 등) | `docker logs fieldlab-echobot` 에 INVITE 가 도착했는가. 없으면 `172.29.77.0/24` 가 다른 Docker 네트워크와 겹치는지(`docker network ls`) |
| `down.sh`가 capture.pcap 비었다고 함 | 통화를 하지 않았거나 sniffer 실패. `docker logs fieldlab-sniffer`(down 전에) |

이 랩의 Docker 이미지와 Asterisk 설정은 작성 환경에서 실행해 보지 못했다(compose 구문과 echobot 정적 빌드, 실행 옵션만 확인). 첫 실행에서 막히는 곳이 있으면 그 단계의 출력을 알려 달라.

## 9. SBC 를 끼운 랩 (Kamailio + rtpengine, 2026-12-01 추가)

### 9.1 왜

콜봇은 실제로는 PBX 가 아니라 SBC 뒤에 붙는 경우가 많다. SBC 는 PBX 와 다르게 행동한다. 이 모드는 그 차이를 먼저 랩에서 본다.

| SBC 동작 | 우리 스택에서 시험되는 것 |
| --- | --- |
| 모든 대화 요청에 `Record-Route` 를 넣는다 | UAS 의 Record-Route 복사(F1), 대화 중 요청이 Contact 가 아니라 Route 로 가는가(D-15, `Dialog.NextHop`) |
| 미디어를 SBC 주소로 끌어오고 SDP 의 `c=`/`o=` 를 바꾼다(rtpengine) | 시그널링 주소 ≠ 미디어 주소, RTP 출발 주소가 SDP 와 같은가(REL-007), RTCP |
| 두 장비 말고는 403 | `-trusted-peers` 를 SBC 주소로 둔 IP 트렁크 |
| Request-URI 를 다음 장비로 바꾼다 | 우리가 받는 Request-URI 가 PBX 가 아닌 SBC 를 거친 모양 |

```text
소프트폰 --> [asterisk 172.29.77.10] --UDP 5060--> [sbc 172.29.77.30: kamailio + rtpengine] --UDP 5090--> [echobot 172.29.77.20]
                                                                              ^ sniffer: echobot 의 네트워크에서 SBC↔echobot 구간 캡처
```

### 9.2 실행

```bash
cd sipstack/test/field/lab
LAB_SBC=1 ./up.sh        # 처음 한 번 SBC 이미지 빌드(apt, 1~3분). 소프트폰 설정은 8장과 같다
# 7000 으로 걸고 8장과 같은 순서(톤, 에코, DTMF, hold/재개, 2분 이상, 끊기)
./down.sh                # 모드는 증빙 폴더의 lab-mode 에서 읽는다. sbc.log 가 더 생긴다
```

`summary.txt`의 역할 이름 `PBX` 는 이 모드에서 **SBC** 다(echobot 이 직접 보는 상대). 기본 모드로 돌아가려면 그냥 `./up.sh`.

### 9.3 이 모드에서 더 볼 것

| 항목 | 기대 | 볼 곳 |
| --- | --- | --- |
| 200 OK 에 Record-Route 가 그대로 있는가 | INVITE 의 Record-Route 와 같은 값, 같은 순서 | `capture.pcap`(Wireshark) 또는 `summary.txt` 1장 |
| 우리 BYE(우리 쪽 종료 시험)의 Route | `Route: <sip:172.29.77.30;lr;...>` 가 있고 SBC 로 간다 | pcap |
| hold re-INVITE 의 SDP | 주소가 SBC, 우리 답의 방향 recvonly | `summary.txt` 4장 |
| RTP | SBC 의 30000~30199 포트와 양방향, 손실 0 % | `summary.txt` 3장 |

### 9.4 문제 해결

| 증상 | 확인 |
| --- | --- |
| SBC 이미지 빌드 실패 `kamailio -c` | 설정 문법 오류. 출력의 줄 번호를 알려 달라 |
| 빌드 실패 `rtpengine.so` 를 못 찾음 | `Dockerfile.sbc`의 설치 목록에 `kamailio-extra-modules`를 더한다 |
| 빌드 실패 apt `Unable to fetch` | Docker 데몬의 프록시 설정. bookworm 저장소는 http 라 인증서 문제는 아니다 |
| 7000 이 바로 끊김 | `docker logs fieldlab-sbc` 에 INVITE 가 보이는가. 403 이면 출발 주소가 표 9.1 의 두 장비가 아니다 |
| 연결되지만 무음 | `docker logs fieldlab-sbc` 의 rtpengine 줄(`offer`, `answer`). rtpengine 이 뜨지 않았으면 `--interface` 주소 |

이 SBC 설정(Dockerfile, `kamailio.cfg`, rtpengine 옵션)은 작성 환경에 Docker 데몬이 없어 실행해 보지 못했다. compose 병합 결과(`docker compose ... config`)와 스크립트 문법만 확인했다. 첫 실행에서 막히는 단계의 출력을 알려 달라.

## 10. M4 S2: REFER 전환 시험 (랩)

준비: 두 번째 소프트폰 계정 **1002**(비밀번호 `lab1002pw`)를 등록한다. 같은 소프트폰에 계정을 하나 더 추가하거나 다른 소프트폰을 쓴다. echobot은 `-transfer=sip:1002@<PBX>`로 떠 있다(compose에 들어 있다).

| 시험 | 방법 | 기대 결과 (summary.txt) |
| --- | --- | --- |
| 전환 성공 | 1001에서 7000으로 건다 → 에코 확인 → `*9` → 1002가 울리면 받는다 | `REFER 전환(호 #n): 202 있음, NOTIFY sipfrag 100 180 200, 우리 BYE 있음` PASS. 1001과 1002가 통화된다 |
| 상담사 거절 | 같은 순서, 1002에서 거절 | Asterisk는 블라인드 전환을 넘긴 순간 200을 알린다(아래). 그래서 성공과 같은 줄이 나온다. 1001은 통화 중 신호를 듣고 봇에게 돌아오지 않는다 |
| 무응답 | 같은 순서, 1002가 받지 않는다(20초) | 위와 같다 |
| 넘길 수 없음 | 1002를 등록하지 않은 채 `*9` | sipfrag 503, 우리 BYE 없음(호 유지). 실패 경로 확인용 |

**Asterisk의 블라인드 전환 보고 (2026-12-01 랩 확인).** Asterisk(PJSIP, `refer_blind_progress` 기본값)는 REFER를 받으면 1001 통화를 다이얼플랜의 1002로 옮기고, 옮기는 즉시 NOTIFY로 100, 180, 200을 보낸다(약 50 ms 안). 1002가 실제로 받았는지는 알려 주지 않는다. 1002를 부를 수 없으면(미등록) 503을 보낸다. 따라서 이 장비에서 봇이 "상담사 거절·무응답"을 알아 고객을 되돌려 받는 일은 REFER로는 할 수 없고, B2BUA 브리지(D-20, S3)나 주의 깊은 전환(S4)이 필요하다.

세 경우를 각각 `./up.sh` … `./down.sh` 한 번씩으로 나눠 돌리면 요약이 섞이지 않는다.

## 11. M4 S2: DNS 로 찾아 거는 호 (랩, RSV-022)

이번에는 **echobot 이 거는 쪽**이다. echobot 이 `sip:1001@pbx.lab` 을 우리 DNS 클라이언트로 찾는다(NAPTR → SRV → A). 랩 DNS(dnsmasq)는 SRV 대상 두 개를 준다. 우선순위가 높은 첫 대상(172.29.77.11)은 아무도 없는 주소라 응답이 없고, echobot 은 Timer B(32초) 뒤(또는 전송 오류가 먼저 나면 그때) 두 번째 대상인 Asterisk 로 같은 INVITE(같은 CSeq, 새 branch)를 다시 보낸다. Asterisk 는 내선 1001(소프트폰)을 울린다.

```bash
cd sipstack/test/field/lab
LAB_DNS=1 ./up.sh        # 처음 한 번 DNS 이미지(dnsmasq) 빌드
```

| 순서 | 할 일 | 보이는 것 |
| --- | --- | --- |
| 1 | 소프트폰 1001 이 등록됐는지 본다 | 등록됨 |
| 2 | 기다린다. `up.sh` 뒤 약 20초에 echobot 이 전화를 건다 | (아직 아무 일 없음) |
| 3 | 첫 대상에서 응답이 없어 약 32초 더 걸린다 | 그 뒤 **1001 이 울린다** (발신자 echobot) |
| 4 | 받는다 | 톤 1초, 그다음 내 목소리 에코. 숫자를 몇 개 눌러 본다 |
| 5 | 10초쯤 뒤 소프트폰에서 끊는다 | |

```bash
./down.sh
```

기대 결과(`summary.txt`): `[PASS] 우리가 건 INVITE 송신 (발신 호)`, `[PASS] 장비의 INVITE 200 OK 수신`, `[PASS] 우리 ACK 송신`, `[PASS] 이름으로 건 호: 시작 1, 응답 1, 실패 0, 다음 서버로 넘김 1, DNS 질의 N`. DNS 질의 기록은 증빙 폴더의 `dns.log` 에 남는다(이 컴퓨터에만). 캡처는 Asterisk 쪽 구간만 담으므로 죽은 첫 대상으로 간 INVITE 는 캡처에 없다. 넘김 횟수는 echobot 통계로 확인한다.

1001 이 울리기까지 1분 가까이 걸리는 것이 정상이다. 2분이 지나도 울리지 않으면 `docker logs fieldlab-echobot 2>&1 | grep -i "outgoing"` 의 마지막 줄을 알려 달라.


## 12. M4 S3: VBGW 두 프로세스와 B2BUA 브리지 (랩, B2B-020, ANC-014, MCT-015)

이번에는 echobot 대신 **VBGW 두 프로세스**가 받는다(D-24). 시그널링 `vbgw`(172.29.77.20:5090)는 7000 으로 온 호(A 레그)를 받으면, 미디어 프로세스 `vbgw-media`(172.29.77.21, RTP 40000–40099)에서 포트를 받아 상담사 1002 로 새 호(B 레그)를 건다. 1002 가 받으면 A 에 200 을 보내고 두 레그의 RTP 를 미디어 프로세스 안에서 잇는다. 두 프로세스는 TCP 7070 제어 연결(mctl, 토큰 확인)로 이어진다.

```
1001 --> Asterisk(.10) --7000--> vbgw(.20) ==mctl==> vbgw-media(.21)
                ^                    | B 레그 INVITE sip:1002@.10
   1002 <-------+--------------------+
   RTP: Asterisk <-> vbgw-media(.21) (A·B 두 레그)
```

준비: 소프트폰 **두 개**(1001, 1002)를 등록한다. 1002 설정은 10장과 같다(사용자 1002, 비밀번호 lab1002pw). 한 Mac 에 소프트폰 두 개를 띄우기 어려우면 1002 는 휴대폰 소프트폰이나 다른 컴퓨터로 해도 된다(그때는 `LAB_EXTERNAL_IP=<Mac 의 LAN IP>`).

```bash
cd sipstack/test/field/lab
git pull origin main
LAB_VBGW=1 ./up.sh       # 처음 한 번 이미지 다시 빌드 (vbgw, vbgw-media 가 추가됨)
docker ps --format '{{.Names}} {{.Status}}' | grep fieldlab   # asterisk, vbgw, media, sniffer 네 개가 Up
```

다섯 가지를 **한 번 올린 랩에서 차례로** 한다(호마다 요약이 따로 나온다).

| 순서 | 할 일 | 보이는 것 |
| --- | --- | --- |
| 1 | 1001 에서 7000 을 건다 | 1002 가 울린다. 1001 에는 연결음 |
| 2 | 1002 에서 받는다. 10초쯤 서로 말해 본다. 1001 에서 숫자 몇 개를 누른다 | 양쪽 말소리. 1002 에 DTMF 소리(소프트폰에 따라 다름) |
| 3 | **1001 에서** 끊는다 | 1002 도 끊긴다 |
| 4 | 다시 1001 → 7000, 1002 가 받고 5초 뒤 **1002 에서** 끊는다 | 1001 도 끊긴다 |
| 5 | 다시 1001 → 7000, 1002 가 울리면 **거절**(Decline 또는 Busy) | 1001 에 통화 중(또는 실패) 안내 |
| 6 | 다시 1001 → 7000, 1002 가 울리는 동안 **1001 에서** 끊는다 | 1002 벨이 멈춘다 |
| 7 | (선택) 다시 연결한 뒤 다른 터미널에서 `docker kill fieldlab-media` | 결과를 그대로 적는다 (아래 참고) |

```bash
./down.sh
```

기대 결과(`summary.txt`):
- 호 1·2: `B 레그 Call-ID 가 A 와 다르고`, `Via 1개`, `목록 밖: 없음`, `B 200 다음에 A 200`, `브리지 중계율 A->B …%, B->A …%`(90 % 이상), `A 레그 쪽(장비)이 끊음 -> 다른 레그 BYE 있음`(호 2 는 `B 레그 쪽`) 모두 PASS.
- 호 3: `B 실패 486 -> A 486`(코드는 Asterisk 와 소프트폰에 따라 486, 603, 480 등. A 와 같으면 PASS).
- 호 4: `A CANCEL -> B CANCEL(SIG), A 최종 487`.
- 끝: `vbgw 에 남은 호 0`, `vbgw-media 에 남은 호 0`.

hold 는 이 랩에서 B2BUA 까지 오지 않을 수 있다. 소프트폰 두 개가 모두 Asterisk 에 붙어 있어서 Asterisk 가 hold 를 스스로 처리(대기 음악)하기 때문이다. re-INVITE 가 왔다면 `B2B-012` 줄이 나온다. 없으면 단위 시험과 스모크로 대신한다.

7번(미디어 강제 종료)은 S5(2026-12-02)부터: vbgw 는 **살아 있고**, 죽은 미디어 프로세스의 호에 약 2초(재연결 유예) 뒤 양쪽 BYE 를 보낸다(MCT-009, MCT-015). 미디어가 하나뿐인 이 랩에서는 그동안 새 호가 503 이고, `docker start fieldlab-media` 로 되살리면 2초 안에 다시 붙어 새 호를 받는다. 미디어를 둘 이상 주면(`-media a,b`) 새 호는 살아 있는 쪽으로 간다(스모크 `vbgw_media_ha.py`). 7번 호는 요약에 `vbgw 이 BYE` 로 끝나고, 통계 줄의 `media_lost`, `media_ended` 가 1 오른다.

공유는 이전과 같이 `summary.txt` 내용만 한다. `capture.pcap`, `vbgw.log.jsonl` 은 이 컴퓨터에만 둔다.

### 12.1 소프트폰이 하나뿐일 때: 자동 상담사 (2026-12-02 추가)

한 소프트폰 앱에 1001 과 1002 를 함께 등록하면, 1001 이 통화를 거는 중에 1002 로 온 호를 받으려 할 때 앱이 그 호를 스스로 거절한다(통화 중 처리). 랩 요약에는 `B 실패 403 -> A 403` 으로 나온다(20261202-095900). vbgw 결함이 아니라 시험 구성의 한계다.

그래서 Asterisk 안에 **자동 상담사**를 두었다. 1001 이 709X 를 누르면 Asterisk 가 vbgw 로 보내고, vbgw 는 같은 번호(`-agent sip:{user}@…`)의 B 레그를 Asterisk 로 건다. Asterisk 는 그 번호를 다이얼플랜(`lab-trunk`)의 자동 상담사로 받는다. 소프트폰은 1001 하나만 등록하면 된다.

| 누르는 번호 | 자동 상담사 | 1001 에서 보이는 것 | 확인하는 요구사항 |
| --- | --- | --- | --- |
| 7090 | 2초 울린 뒤 받아서 에코 | 연결음 2초, 그다음 내 목소리가 되돌아온다(고객 → vbgw-media → 상담사 → vbgw-media → 고객, 브리지 양방향). 숫자를 누르면 그 소리도 돌아온다. **`#` 은 누르지 않는다**(Asterisk 에코가 끝난다). 10초 뒤 1001 에서 끊는다 | B2B-006, 009, ANC-001, 005 |
| 7091 | 받아서 6초 에코 뒤 상담사 쪽이 끊음 | 6초쯤 에코 뒤 통화가 끊긴다 | B2B-009 (상담사 쪽 BYE) |
| 7092 | 3초 울린 뒤 통화 중 | 통화 중 신호 | B2B-007 (486) |
| 7093 | 받지 않음 | 연결음. 5초 뒤 1001 에서 끊는다 | B2B-008 (CANCEL) |
| 7000 | 상담사 1002(소프트폰) | 1002 를 받을 수 있는 두 번째 기기가 있을 때만 | B2B-020 |

```bash
cd sipstack && git pull origin main
cd test/field/lab
LAB_VBGW=1 ./up.sh      # asterisk 설정이 바뀌어 다시 읽는다
# 1001 에서 7090, 7091, 7092, 7093 을 차례로 한 번씩
./down.sh
```

기대 결과(`summary.txt`): 호 1(7090) `브리지 중계율 A->B …%, B->A …%` 90 % 이상, `A 레그 쪽(장비)이 끊음 -> 다른 레그 BYE 있음`. 호 2(7091) `B 레그 쪽(장비)이 끊음`. 호 3(7092) `B 실패 486 -> A 486`. 호 4(7093) `A CANCEL -> B CANCEL(SIG), A 최종 487`. 끝에 남은 호 0.

사람이 들어야 하는 사람 대 사람 대화(B2B-020, ANC-014)는 두 번째 기기가 있을 때 7000 으로 한다. 휴대폰에 소프트폰(Linphone, Zoiper)을 깔고 1002 로 등록한다. Mac 과 같은 Wi-Fi 에서 `LAB_EXTERNAL_IP=<Mac 의 LAN IP> LAB_VBGW=1 ./up.sh` 로 올리고, 두 소프트폰 모두 서버를 그 IP 로 둔다. macOS 방화벽이 UDP 5060, 10000–10040 을 막지 않아야 한다.

에코 모드(상담사 없이 미디어 프로세스가 톤과 에코로 받음)도 확인하려면 `LAB_VBGW=1 LAB_VBGW_AGENT= ./up.sh` 로 올리고 1001 → 7000 을 건다. 요약에 `호 1 (에코(B 레그 없음))` 이 나온다.

## 13. M4 S4: 봇 엔진 연동 (랩, VBG-027, RFR-022)

`LAB_VBGW=1` 구성에 **시험용 봇 엔진**(`fieldlab-botengine`, 172.29.77.22, WebSocket 8080, gRPC 9090)이 함께 뜬다. 1001 이 **71XX**(예: 7100)를 누르면 vbgw 가 받고, 미디어 프로세스가 봇 엔진에 연결한 뒤 200 을 보낸다(D-28). 봇은 0.5초 삑 소리를 낸 뒤 들은 소리를 되돌려 준다(에코 봇). 통화 중 숫자로 봇에게 전환을 시킨다. 상담사는 Asterisk 의 자동 상담사 7090(에코)이라 소프트폰은 1001 하나면 된다.

```
1001 -> Asterisk -71XX-> vbgw(.20) ==mctl==> vbgw-media(.21) ==WS 또는 gRPC==> botengine(.22)
                                                    봇의 transfer 요청 -> vbgw -> 상담사 7090
```

| 숫자 | 봇이 하는 일 | 1001 에서 들리는 것 | 확인 |
| --- | --- | --- | --- |
| (연결) | start 받고 삑 0.5초, 그다음 에코 | 연결음 잠깐 → 삑 → 내 목소리 | D-28, VBG-001~003 |
| 9 | `transfer{mode:bridge}` → vbgw 가 7090 에 건다 → 브리지 | 2초쯤 뒤 다시 에코(이번엔 7090 의 에코) | VBG-006, B2B |
| 8 | `transfer{mode:attended}` → vbgw 가 7090 에 건 뒤 1001 쪽에 REFER(Replaces) | 2초쯤 뒤 7090 에코. Asterisk 가 1001 과 7090 을 직접 잇고 vbgw 는 빠진다 | RFR-016, RFR-022 |
| 7 | `transfer{mode:refer}` → vbgw 가 1001 쪽에 REFER(7090) | 7090 으로 넘어간다 | RFR, VBG-006 |
| # | `hangup` | 통화가 끊긴다 | VBG-007 |

```bash
cd sipstack && git pull origin main
cd test/field/lab
LAB_VBGW=1 ./up.sh       # 이미지 다시 빌드 (봇 엔진 추가)
docker ps --format '{{.Names}}' | grep fieldlab   # asterisk, vbgw, media, botengine, sniffer
```

순서 (한 번 올린 랩에서 차례로, 각 호 10초 안팎):

1. 1001 → **7100**. 삑 다음 에코를 확인하고 **9** 를 누른다. 7090 에 이어지면 몇 초 말하고 1001 에서 끊는다.
2. 1001 → 7100. 에코 확인 뒤 **8**. 7090 으로 넘어가면 몇 초 말하고 끊는다.
3. 1001 → 7100. 에코 확인 뒤 **7**. 넘어가면 끊는다.
4. 1001 → 7100. 에코 확인 뒤 **#**. 봇이 끊는다.

```bash
./down.sh
```

기대 결과(`summary.txt`): 호마다 `(봇)`, `180 다음 200`, `봇 호 RTP: 수신 …, 송신 …`. 호 1 `봇 브리지 전환` 과 `브리지 뒤 상담사 레그 RTP`, 호 2 `봇 주의 깊은 전환`, `REFER(Replaces) 응답 202`, `NOTIFY sipfrag [200]`, 호 3 `봇 REFER 전환`, 끝에 `봇 엔진 세션 4개` 와 세션마다 끝난 이유(`bridged`, `transferred`, `transferred`, `bot_hangup`).

gRPC 로도 확인하려면 `LAB_BOT_URL=grpc://172.29.77.22:9090 LAB_VBGW=1 ./up.sh` 로 올리고 1~4를 한 번 더 한다. 요약의 봇 엔진 세션 줄이 `grpc` 로 나온다.

알아 둘 것:
- 주의 깊은 전환에서 Asterisk 가 1001 쪽 레그를 먼저 끊으면 `전환 뒤 우리가 A 레그 BYE` 가 CHECK 로 나온다. Asterisk 가 두 호를 직접 이으면서 자기 쪽에서 정리한 것이라 정상이다(봇의 end 는 `transferred`).
- 봇 엔진 로그(`bot.sessions.jsonl`)에는 번호가 없다(프레임 수, 끝난 이유만). 공유는 이전처럼 `summary.txt` 만 한다.
- 7090 을 울리는 2초 동안 1001 은 봇과 연결된 채다(상담 호). 7090 이 받지 않으면(예: 7092 로 바꿔 시험) 봇이 실패 결과를 받고 1001 은 봇과 남는다.

## 14. M4 S4: 공식 gRPC 라이브러리와 교차 확인 (VBG-025)

지금까지 gRPC 시험은 우리가 만든 봇 엔진끼리였다. 여기서는 **공식 gRPC 라이브러리(Python `grpcio`)로 만든 봇 서버**에 우리 gRPC 클라이언트(`vbg/grpc`, 표준 라이브러리 h2c)가 붙는지 본다. 봇 서버의 메시지 클래스는 `vbg/vbgw.proto`에서 `grpcio-tools`가 그 자리에서 만든다(우리 protobuf 부호화와 공식 구현의 교차 확인도 된다). 봇 동작은 시험용 봇 엔진과 같다(삑, 에코, 9 브리지 전환, # 끊기).

준비: Mac에 `go`와 `python3`(3.9 이상). 처음 한 번 `pip`로 `grpcio`, `grpcio-tools`를 받는다(인터넷 필요. 사내 프록시가 막으면 아래 "막힐 때").

### 14.1 자동 시험 (Docker 없음, 약 1분)

```bash
cd sipstack && git pull origin main
cd test/interop
./run_grpcio.sh
```

스크립트가 하는 일: `vbgw`·`vbgw-media`를 빌드 → `.venv`에 grpcio 설치(처음만) → grpcio 봇(127.0.0.1:50051) → `vbgw-media -bot grpc://127.0.0.1:50051` → `vbgw -bot` → 가짜 발신자로 호 두 개(9로 브리지 전환, #로 봇이 끊음) → 판정.

기대 결과(`test/interop/out/summary.txt`, 번호 없음, 공유 가능):
- `[PASS]` 13~14개, `판정: PASS …, FAIL 0`
- `bot engine sessions: [('grpcio', 'bridged', True, …), ('grpcio', 'bot_hangup', None, …)]`
- `start decoded by protobuf: version 0.2, rate 8000` (우리가 부호화한 start를 공식 protobuf가 읽었다)
- 끝의 `봇 서버: grpcio bot … grpcio 1.xx`

스크립트 자체를 의심할 때는 `BOT_IMPL=go ./run_grpcio.sh`로 같은 흐름을 Go 시험 봇 엔진으로 돌려 본다(이건 PASS가 나와야 한다).

### 14.2 랩에서 소프트폰으로 (선택)

grpcio 봇을 Mac에서 띄우고 Docker 랩의 미디어 프로세스가 Mac으로 붙게 한다.

```bash
# 터미널 1: grpcio 봇 (14.1을 한 번 돌려 .venv 가 있어야 한다)
cd sipstack/test/interop
.venv/bin/python grpcio_bot.py --listen 0.0.0.0:50051 --token lab-bot-token --transfer sip:7090@172.29.77.10

# 터미널 2: 랩
cd sipstack/test/field/lab
LAB_BOT_URL=grpc://host.docker.internal:50051 LAB_VBGW=1 ./up.sh
```

1001 → 7100, 13장과 같은 순서(9, 8, 7, #). 터미널 1에 세션마다 JSON 한 줄이 찍힌다(`"transport": "grpcio"`). `./down.sh` 뒤 `summary.txt`의 봇 엔진 세션 줄은 비어 있을 수 있다(봇이 컨테이너 밖이라). 터미널 1의 줄을 대신 공유한다(번호 없음).

### 14.4 WebSocket 교차 확인 (Python `websockets`, 2026-12-02 추가)

같은 방법으로 우리 WebSocket 클라이언트(`vbg/ws`)를 널리 쓰이는 Python `websockets` 서버에 붙인다(VBG-025의 WebSocket 쪽).

```bash
cd sipstack && git pull origin main
cd test/interop
./run_ws.sh          # 처음 한 번 같은 .venv 에 websockets 를 설치
```

기대 결과(`out/summary.txt`): `판정: PASS 14, FAIL 0`, `bot engine sessions: [('websockets', 'bridged', True, …), ('websockets', 'bot_hangup', None, …)]`, `start decoded by the other implementation: version 0.2, rate 8000`. 스크립트 자체는 `BOT_IMPL=go-ws ./run_interop.sh` 로 확인한다.

### 14.5 TLS 교차 확인 (wss, grpcs, BTL-010, 2026-12-09 추가)

같은 두 서버를 TLS로 띄우고 클라이언트 인증서를 요구하게 한다. 스크립트가 시험 CA, 봇 서버 인증서(SAN `127.0.0.1`), vbgw-media 클라이언트 인증서를 `out/certs`에 새로 만든다(`tools/mkcert`). vbgw-media는 `-bot wss://…` 또는 `grpcs://…`와 `-bot-ca`, `-bot-cert`, `-bot-key`로 붙는다.

```bash
cd test/interop
BOT_TLS=1 ./run_ws.sh       # websockets, wss://127.0.0.1:8090/v0/session
BOT_TLS=1 ./run_grpcio.sh   # grpcio, grpcs://127.0.0.1:50051
```

기대 결과: `판정: PASS 15, FAIL 0`, 마지막 PASS 줄이 `TLS on both sessions with our client certificate`다. `BOT_IMPL=go BOT_TLS=1`, `BOT_IMPL=go-ws BOT_TLS=1`은 Go 시험 봇 엔진으로 스크립트를 확인한다(13개). 2026-12-09 처음 돌려 BTL-010을 닫았다. 이때 판정의 봇 규격 버전 기대값을 0.3에서 0.4로 고쳤다(M6 S3, 평문 판도 같이 고침).

### 14.3 막힐 때

| 증상 | 확인 |
| --- | --- |
| `pip install` 실패(인증서, 프록시) | 사내 프록시면 `pip install --proxy http://<프록시> …` 또는 `PIP_CERT`. 안 되면 출력 마지막 줄을 알려 달라 |
| `No matching distribution` | Python 버전이 너무 새롭거나 오래됐다. `python3 --version`을 알려 달라 |
| `180 before 200` FAIL, 503 | 미디어 프로세스가 봇에 못 붙었다. `out/media.log`, `out/bot.log` 의 마지막 줄 |
| 14.2 에서 7100 이 503 | `host.docker.internal` 이 안 풀린다(Docker 설정). Mac의 LAN IP로 `LAB_BOT_URL=grpc://<IP>:50051` |

## 15. M4 S5: 우리 proxy 와 포킹 (랩, PRX-025, FRK-012)

echobot 자리(트렁크 .20:5090)에 우리 `sipproxy` 를 두고 그 뒤에 echobot 두 대(.23, .24)를 둔다. proxy 는 정적 표로 포킹하고 Record-Route 를 넣는다. Asterisk 의 자동 상담사 7092(통화 중)·7093(계속 울림)도 대상으로 쓴다.

```bash
cd sipstack && git pull origin main
cd test/field/lab
LAB_PROXY=1 ./up.sh
```

1001 에서 차례로 건다(각각 몇 초 듣고 끊는다. 7203 은 끊지 않고 기다린다).

| 번호 | 무엇 | 기대 |
| --- | --- | --- |
| 7000 | echobot 두 대 병렬 | 곧 연결, 톤과 에코. 두 대가 다 받으므로 Asterisk 가 두 번째 대화를 ACK 뒤 BYE 로 정리한다 |
| 7201 | echobot1 + 7093 병렬 | 곧 연결. 7093 쪽은 CANCEL 로 멈춘다 |
| 7202 | 7092(q=1) 다음 echobot2(q=0.5) | 약 3초 뒤(486) echobot2 가 받는다 |
| 7203 | 7093 만 | 10초(랩의 Timer C) 뒤 CANCEL, 1001 에 실패 |

끝나면 `./down.sh`. `summary.txt` 에 호마다 가지(대상, 받은 응답, CANCEL 시각), 위로 간 응답, 판정 `[PASS]/[FAIL]`, proxy 지표가 나온다. 이 흐름은 루프백에서 같은 순서로 미리 돌려 30개 검사 모두 PASS 를 확인했다(Asterisk 대신 가짜 장비).

막힐 때: 7000 이 404 면 proxy 표에 `echo` 가 없다(compose 의 `-route`). 72XX 가 Asterisk 에서 바로 끊기면 `extensions.conf` 가 갱신되지 않았다(`./down.sh` 후 다시 `up.sh`).

## 16. M4 S5: Kamailio dispatcher 뒤 VBGW 두 쌍 (랩, HAA-007)

트렁크 자리(.20:5090)에 Kamailio dispatcher, 그 뒤에 vbgw1(.40)+media1(.41), vbgw2(.42)+media2(.43), 봇 엔진(.22). dispatcher 는 2초마다 OPTIONS 로 두 노드를 보고, 200 이 아니면 뺀다. vbgw 는 SIGTERM 을 받으면 OPTIONS·새 INVITE 에 503 으로 답하고 남은 호를 상태별로 정리한다(D-36, `operations-vbgw.md` 2장): 봇 호는 봇에 `shutdown` 예고(시험 봇은 짧은 삑 뒤 끊는다), 상담사 호(709X)는 REFER+Replaces 로 Asterisk 에 넘긴다. 랩 시간은 soft 10초, hard 15초, 상담사 30초(`lab-ha.env`, 운영 기본은 60초, 120초, 5분).

종료 안내 음성(선택): Mac 에서 `tools/make-farewell.sh` 를 한 번 돌리면 `test/field/lab/assets/farewell-ko.wav` 가 생기고 랩의 미디어 프로세스가 그것을 쓴다. 없으면 내장 차임(1초).

```bash
cd sipstack/test/field/lab
LAB_HA=1 ./up.sh                       # 처음은 Kamailio 이미지 빌드로 1~2분
```

1. 1001 → 7100 을 4번(각각 몇 초 듣고 끊는다). 두 노드에 번갈아 간다.
2. 7100 을 하나 걸어 둔 채 다른 터미널에서 `docker kill -s TERM fieldlab-vbgw1`.
3. 5초 기다린 뒤 7100 을 4번 더. 모두 vbgw2 가 받는다. 2의 통화가 vbgw1 이었다면 SIGTERM 직후 짧은 삑 뒤 봇이 끊는다.
4. `docker start fieldlab-vbgw1`, 10초 뒤 7100 을 2번. 다시 두 노드에 간다.
5. 상담사 호 넘기기: 1001 → **7090**(자동 상담사, 에코). 에코가 들리면 다른 터미널에서 `docker kill -s TERM fieldlab-vbgw1 fieldlab-vbgw2`. **통화가 끊기지 않고 에코가 계속되어야 한다**(Asterisk 가 1001 과 7090 을 직접 이음). 10초 뒤 1001 이 끊는다.
6. `./down.sh`.

`summary.txt`: 노드별 감시 상태 변화(up → 503 → none), 호마다 간 노드와 응답, 드레인 뒤 새 호의 노드 비율(기대 100 % vbgw2), 감시가 알기 전의 호(vbgw1 의 503 을 받고 vbgw2 로 넘어감), 드레인 중 호의 끝, 두 vbgw 의 드레인 로그 줄. 같은 흐름을 루프백에서 가짜 dispatcher 로 미리 돌려 검사 5개 모두 PASS 를 확인했다. Kamailio 설정은 이미지 빌드 때 `kamailio -c` 로 문법을 확인한다(랩에서 처음 실제로 돈다).

막힐 때: 이미지 빌드가 apt 에서 실패하면 SBC 모드(9.4)와 같은 원인이다. 7100 이 503 이면 `docker logs fieldlab-echobot | tail -5`(dispatcher) 와 `docker logs fieldlab-vbgw1 2>&1 | tail -3` 의 마지막 줄(번호 없이)을 알려 달라.

## 17. M4 종합 시험 (S6-04, 게이트 전 한 번)

M4에서 만든 것을 한 번에 다시 확인한다. 모드마다 `up.sh` → 전화 → `./down.sh`를 한 번씩 하고(각 10~15분), 마지막에 요약을 한 파일로 모은다. 소프트폰은 1001 하나로 된다. 모드를 바꿀 때는 반드시 `./down.sh`로 마감한다(마감하지 않으면 다음 `up.sh`가 묻는다).

```bash
cd sipstack && git pull origin main
cd test/field/lab
../../../tools/make-farewell.sh   # (선택) 종료 안내 음성, 한 번 (Mac)
```

| 순서 | 모드 | 거는 번호와 할 일 | 보는 것 |
| --- | --- | --- | --- |
| 1 | `./up.sh`(직접) | 7000: 톤, 말하기, `1 2 3 #`, hold 10초, 70초 이상 유지, 끊기 | M3 회귀: 에코, DTMF, hold, 세션 갱신 |
| 2 | `LAB_SBC=1 ./up.sh` | 7000: 1과 같게(짧게) | Record-Route 경유, rtpengine 미디어 |
| 3 | `LAB_DNS=1 ./up.sh` | 기다리면 1001이 울린다(약 1분). 받고 10초 뒤 끊기 | 이름으로 찾기, 다음 서버 넘김 |
| 4 | `LAB_VBGW=1 ./up.sh` | 7090: 10초 말하고 1001이 끊기. 7091, 7092, 7093 한 번씩. 7100: 9(브리지), 7100: 8(주의 깊은 전환), 7100: 7(REFER), 7100: # | B2BUA, 봇(WS), 전환 세 가지, **녹취**: 증빙 폴더 `recordings/*.wav`를 들어 본다(왼쪽 고객, 오른쪽 상담사, ANC-014) |
| 5 | `LAB_BOT_URL=grpc://172.29.77.22:9090 LAB_VBGW=1 ./up.sh` | 7100: 9, 7100: # | 봇(gRPC) |
| 6 | `LAB_PROXY=1 ./up.sh` | 7000, 7201, 7202, 7203(끊지 않고 기다림) | 포킹, CANCEL, Timer C |
| 7 | `LAB_HA=1 ./up.sh` | 7100 네 번 → 7100 걸어 둔 채 `docker kill -s TERM fieldlab-vbgw1` → 5초 뒤 7100 네 번 → `docker start fieldlab-vbgw1` → 7090 통화 중 `docker kill -s TERM fieldlab-vbgw1 fieldlab-vbgw2`(에코가 이어지는지) | 넘김 100 %, 봇 예고, 상담사 넘김 |
| 8 | (선택) `LAB_BOT_ON_SHUTDOWN=ignore LAB_HA=1 ./up.sh` | 7100 통화 중 두 vbgw에 TERM, 끊지 않고 기다림 | soft(10초) 뒤 종료 안내(음성 또는 차임)를 듣고 끊김, D-36 |

끝나면 요약을 모은다(오늘 폴더 전부, 또는 폴더 이름을 준다):

```bash
./collect-m4.sh            # -> test/field/evidence/m4-summary-<시각>.txt
```

이 파일만 공유한다(번호 없음, 공유 전 점검을 거친다). `recordings/`, pcap, 로그는 이 컴퓨터에만 둔다. 사람이 듣고 확인한 것(에코, 녹취 두 목소리, 넘김 뒤 에코, 종료 안내)은 답장에 O/X로 적어 준다.

## 18. M5 S1·S2: TLS 와 SDES-SRTP (랩, TLS-026, SRT-025)

Asterisk 와 VBGW 사이 트렁크를 TLS(SIP)와 SRTP(미디어)로 바꿔 건다. 소프트폰 구간은 평문 그대로다.

```
1001 --UDP--> [asterisk .10] ==TLS 5061/5091, RTP/SAVP(SDES)==> [vbgw .20, -srtp required] --mctl--> [vbgw-media .21]
                    ^==== B 레그도 TLS + SDES (sip:{user}@172.29.77.10:5061;transport=tls) ====+
```

```bash
cd sipstack && git pull            # m5-s1s2 브랜치면 git checkout m5-s1s2 && git pull
cd test/field/lab
LAB_SECURE=1 ./up.sh               # 처음 한 번 certs 서비스가 ./certs 에 시험용 CA 와 인증서를 만든다
```

| 순서 | 거는 번호 | 보는 것 |
| --- | --- | --- |
| 1 | 7090 (자동 상담사) | 연결되고 에코가 들린다. B 레그(vbgw -> Asterisk)도 TLS·SRTP다 |
| 2 | 7000 (상담사 1002) | 1002 가 받으면 서로 들린다 |
| 3 | 7100 (봇) | 봇 에코가 들린다(봇 엔진 연결은 평문 ws, F2 의 wss 는 14장 교차 확인 방식으로 따로 본다) |

통화 중 Asterisk 쪽 확인(선택):

```bash
docker exec fieldlab-asterisk asterisk -rx "pjsip show channelstats"   # 채널이 보이면 SRTP 여부는 아래로
docker exec fieldlab-asterisk asterisk -rx "core show channels verbose" | head
```

끝나면 `./down.sh`. `summary.txt` 의 자동 판정:

- 평문 SIP(UDP 5090, PBX <-> vbgw) 0건
- TLS 레코드(핸드셰이크와 데이터)가 있다
- PBX <-> 미디어 RTP 가 182바이트(SRTP, 80비트 태그)이고 평문 172바이트가 0건

**틀린 인증서(TLS-026 둘째 조건)**: `down.sh` 뒤 `./certs` 를 복사해 두고, 같은 CA 로 SAN 이 틀린 인증서를 만들어 다시 올린다(`certs` 서비스는 파일이 있으면 만들지 않는다). 소프트폰 없이 `docker exec fieldlab-asterisk asterisk -rx "channel originate Local/7090@lab-in application Wait 6"` 로 건다. 끝나면 복사해 둔 인증서로 되돌린다.

```bash
go run ./tools/mkcert -dir test/field/lab/certs -name pbx -san 172.29.77.99,wrong.lab   # vbgw 가 B 레그를 거부: sip_tls_handshake_failed_total{reason="name"}
go run ./tools/mkcert -dir test/field/lab/certs -name vbgw -san 172.29.77.99,wrong.lab  # Asterisk 가 거부: server identity does not match
```

2026-12-09 처음 돌려 TLS-026, SRT-025 를 닫았다(`evidence.md`). 이때 vbgw 가 `sip:...;transport=tls` 상담사 주소를 `-prefer-tls` 없이는 버리던 결함을 고쳤다(TLS-019, 커밋 `9e2eceb`).

막힐 때:
- Asterisk 로그에 `res_srtp` 나 `SRTP` 를 못 찾는다는 줄이 있으면 이미지에 SRTP 모듈이 없다. `docker exec fieldlab-asterisk asterisk -rx "module show like srtp"` 로 확인하고 결과를 공유한다(이미지를 바꿔야 한다).
- `transport-tls` 가 올라오지 않으면 `docker exec fieldlab-asterisk asterisk -rx "pjsip show transports"` 와 `docker logs fieldlab-asterisk | grep -i tls` 를 본다. 인증서 경로는 `/etc/asterisk/certs/pbx.pem` 이다.
- vbgw 가 TLS 상대를 거부하면 `docker logs fieldlab-vbgw 2>&1 | grep -i tls`. 인증서 SAN 에 `172.29.77.10`(PBX)과 `172.29.77.20`(vbgw)이 들어 있어야 한다.

## 19. M5 S5: 등록·Outbound, 트렁크 프로파일, 토폴로지 은닉 (랩, OUT-009, CMP-008, SBC-028)

M5 게이트 전 랩 종합(G-00)에서 18장(TLS, SDES)과 함께 돌린다. 두 번 올린다.

### 19-1. 등록과 프로파일 (`LAB_M5=1`)

LAB_VBGW=1(12장) 위에서 vbgw 가 Asterisk 에 등록하고(`test/field/lab/m5/regs.json`: aor `echobot`, Expires 60, Outbound), Asterisk 는 트렁크 호를 고정 주소 대신 등록된 Contact 로 보낸다. 트렁크 프로파일은 `asterisk`(`m5/sbc.json`)다.

```bash
cd sipstack && git pull
cd test/field/lab
LAB_M5=1 ./up.sh
docker exec fieldlab-asterisk asterisk -rx "pjsip show contacts"   # echobot aor 에 sip:vbgw@172.29.77.20:5090 이 보여야 한다
```

| 순서 | 할 일 | 보는 것 |
| --- | --- | --- |
| 1 | 1001 에서 7090 | 에코. 호가 등록된 Contact 로 왔다 |
| 2 | 1001 에서 7000 | 1002 가 받고 서로 들린다. B 레그에 100rel, Session-Expires 1800, Remote-Party-ID 가 붙는다(요약이 센다). 1002 화면의 발신번호가 1001 이다 |
| 3 | 1001 에서 7100 | 봇 에코 |
| 4 | `./m5/flap.sh` | vbgw 를 90초 망에서 뗐다 붙인다. 끝에 "다시 등록됨" |
| 5 | 다시 1001 에서 7090 | 에코 |

`./down.sh` 의 `summary.txt` 가 REGISTER·200 수, Outbound 표시, 등록 Contact 로 온 INVITE, B 레그 프로파일 표시, 재등록 여부를 판정한다.

- 2026-12-09 처음 돌려 OUT-009, CMP-008 을 닫았다(`evidence.md`). Asterisk 23.5 는 Outbound 를 광고하지 않았다. Asterisk 는 `Dial(PJSIP/7090@echobot)` 에서 등록 Contact 의 사용자부를 번호로 바꿔 보낸다(`INVITE sip:7090@172.29.77.20:5090`). 그래서 `analyze_m5.py` 는 Request-URI 의 host:port 가 등록 Contact 와 같은지로 센다. 이 랩의 aor 에는 고정 contact 가 없어서(up.sh 가 확인) 그 주소로 온 호는 등록에서 온 것이다. 소프트폰 없이 건 시험 호(Asterisk `channel originate`)는 PAI 가 없어 B 레그에 Remote-Party-ID 가 붙지 않는 것이 맞다.
- 망을 다시 붙여도 vbgw 는 바로 등록하지 않고 재시도 대기(이번에는 1분 42초)가 끝나야 등록한다. `flap.sh` 의 2분 기다림 안에 들어오지만 아슬아슬하다.
- Asterisk(pjsip)는 RFC 5626 Outbound 를 광고하지 않을 수 있다. 그러면 vbgw 는 Outbound 없이 등록하고(`vbgw_registration_outbound 0`) keepalive 를 보내지 않는다. 그래도 재등록은 갱신 실패 → 대기 → 재시도로 일어난다. 결과를 그대로 공유한다.
- Asterisk 는 이 랩에서 등록에 비밀번호를 묻지 않는다(트렁크 endpoint 가 IP 로 식별되기 때문). 401 응답 경로는 CI 스모크 `vbgw_register.py` 가 본다.

### 19-2. 토폴로지 은닉 (`LAB_PROXY=1 LAB_HIDE=1`)

15장의 proxy 랩에서 sipproxy 를 은닉 모드(`-hide-topology`, 키 `m5/hide.key` 는 up.sh 가 처음 한 번 만든다)와 PBX 트렁크 동시 INVITE 상한 1(`m5/hide-sbc.json`)로 띄운다.

```bash
LAB_PROXY=1 LAB_HIDE=1 ./up.sh
```

| 순서 | 할 일 | 보는 것 |
| --- | --- | --- |
| 1 | 1001 에서 7000, 몇 초 뒤 끊음 | 에코가 들리고 정상 종료 |
| 2 | 1001 에서 7203(Timer C 동안 울림)을 걸어 둔 채, 두 번째 줄(또는 1002)에서 7000 | 두 번째 호가 바로 실패한다(503) |

`summary.txt` 판정: proxy → echobot 메시지의 Via, Record-Route, Route 와 장비 이름 헤더에 PBX 주소가 0건, 요청의 Via 는 1개, 503 이 1건 이상.

2026-12-09 처음 돌려 SBC-028 을 닫았다(`evidence.md`, 실행 두 번). 상한 시험(2번)은 소프트폰 없이 Asterisk 에서 걸어도 된다. 7203 을 건 뒤 10초 안에 7000 을 건다.

```bash
docker exec fieldlab-asterisk asterisk -rx "channel originate Local/7203@lab-in application Wait 20"
docker exec fieldlab-asterisk asterisk -rx "channel originate Local/7000@lab-in application Wait 4"   # 503 이어야 한다
```

이 실행만으로는 proxy → echobot 메시지가 없어 은닉 판정이 FAIL 로 나온다. 은닉은 1번(7000 이 연결된 호)이 있는 실행에서 본다. From, To, Contact 와 SDP 는 proxy 가 바꾸지 않는다(그것까지 가리는 것은 B2BUA 다).

## 20. M6 S2: FreeSWITCH 상호 운용 (랩, IOP-001~004, CMP-009)

Asterisk 자리에 FreeSWITCH를 두고 VBGW를 붙인다. 목적은 "Asterisk 말고 다른 PBX에도 붙는가"를 보는 것이다(D-51). 이 모드는 Docker 없는 환경에서 만들었고, 2026-12-09 사용자 Mac에서 처음 돌려 IOP-001~003을 닫았다(FreeSWITCH 1.11.3). 그때 설정을 고친 것: 소프트폰 등록을 랩 도메인 하나로 받기, 소프트폰 NAT 처리, 바깥 주소는 소프트폰에게만(`autonat:`), 7400 레그에 SRTP 강제.

막힐 때:
- 1001과 1002는 **서로 다른 앱**에 등록한다(예: Linphone과 Zoiper). 한 앱에 두 계정을 넣으면 1002에서 받는 순간 앱이 1001의 거는 호를 끊는다(CANCEL·BYE `ORIGINATOR_CANCEL`).
- 랩을 다시 올린 뒤 소프트폰이 등록되지 않으면 앱을 완전히 종료했다 다시 연다. Docker Desktop의 UDP 포워딩이 예전 출발 포트를 기억해 패킷이 컨테이너에 닿지 않는다.
- 12/09까지는 vbgw가 FreeSWITCH의 기동이 끝나기 전에 등록해 `503 Maximum Calls In Progress`와 `Retry-After: 300`을 받고 5분을 기다렸다. 12/10부터 vbgw는 FreeSWITCH가 `is ready`이고 TLS 프로필이 RUNNING일 때 뜬다(`docker-compose.fs.yml` healthcheck). 그래도 503이 나오면 `docker restart fieldlab-vbgw`.
- 같은 Mac의 두 소프트폰은 마이크와 스피커를 함께 쓰므로 귀로는 소리 방향을 가리기 어렵다. 방향은 캡처로 본다.

### 20-1. 올리기

```
cd test/field/lab
LAB_FS=1 ./up.sh            # TLS Contact 기본(;transport=tls)
LAB_FS=1 LAB_FS_CONTACT=sips ./up.sh   # 두 번째 실행: sips: Contact (D-47 두 형식 확인)
```

두 번째 실행에서는 7400만 건다. `summary.txt`의 IOP-003 두 줄만 보고 나머지 FAIL은 걸지 않은 번호다. vbgw는 SIP 메시지 본문을 로그에 남기지 않으므로, 우리 Contact는 통화 중 FreeSWITCH에서 본다(2026-12-09 확인).

```bash
docker exec fieldlab-freeswitch fs_cli -x "uuid_dump <uuid>" | grep sip_recover_contact   # <sips:vbgw@172.29.77.20:5091>
```

- 소프트폰은 FreeSWITCH에 등록한다. 서버는 `LAB_EXTERNAL_IP`, 포트 5060, UDP, 1001/lab1001pw다. 상담사 폰은 1002/lab1002pw다.
- vbgw는 FreeSWITCH의 사용자 `vbgw`로 등록한다(`lab/fs/regs.json`). 확인은 `docker exec fieldlab-freeswitch fs_cli -x "sofia status profile lab reg"`로 한다.
- 트렁크 프로파일은 `freeswitch`다(`lab/fs/sbc.json`).

### 20-2. 걸 번호

| 번호 | 경로 | 확인 | 요구사항 |
| --- | --- | --- | --- |
| 7000 | FreeSWITCH → vbgw(UDP) → 1002(B2BUA) | 서로 들린다. B 레그에 100rel, 세션 타이머, PAI | IOP-001, CMP-009 |
| 7100 | FreeSWITCH → vbgw(UDP) → 봇 | 삐 소리와 에코. 봇 호에서 9를 누르면 7090(FreeSWITCH 에코)으로 브리지 | IOP-001 |
| 7300 | FreeSWITCH → 등록된 Contact → vbgw → 1002 | 1002가 받는다 | IOP-002 |
| 7400 | FreeSWITCH → vbgw TLS 5091, SRTP 필수 → 봇 | 삐 소리와 에코. 1001이 끊으면 BYE가 TLS로 간다(D-47) | IOP-003 |

### 20-3. 내리기와 판정

`./down.sh`가 `finish-fs.sh`를 부른다. 결과는 `summary.txt`의 각 줄 PASS·FAIL과 `EVIDENCE.md` 표다. 판정 항목은 다음과 같다.
- 등록: 401 뒤 200
- 7000·71XX·7300의 200과 BYE
- B 레그의 프로파일 헤더
- 5091의 TLS 레코드
- RTP 흐름: 평문과 SRTP가 한 흐름에 섞이지 않고, SRTP 흐름이 하나 이상

### 20-4. SBC 랩 다시 (IOP-004)

2026-12-09 M6 코드로 돌려 IOP-004 를 닫았다(`evidence.md`, Kamailio 5.6.3, rtpengine 10.5.3). 우리가 끊는 2차 시험은 같은 실행에서 두 번째 호를 건 뒤 `docker stop fieldlab-echobot` 으로 했다. 이 모드의 sniffer 는 echobot 의 네트워크를 함께 쓰므로(`network_mode: service:echobot`) echobot 이 멈출 때 같이 멈춰, 우리 BYE 는 캡처에 남지 않는다. BYE 의 Route 와 200 OK 는 `echobot.log.jsonl` 에서 본다.

9장의 `LAB_SBC=1 ./up.sh`(Kamailio + rtpengine)를 M6 코드로 한 번 더 돌린다. 판정은 9장과 같다. 결과는 `docs/interop.md`의 SBC 행에 적는다.
