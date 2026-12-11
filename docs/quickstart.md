# 빠른 시작: 30분 안에 호 한 통 (DOC-001)

새 Linux 서버에 vbgw와 vbgw-media를 띄우고, 소프트폰으로 에코 호를 한 통 건다. 봇과 상담사 연결은 그다음 단계다(D-58 ④). 운영 중의 일은 [runbook.md](runbook.md), 플래그는 [flags.md](flags.md)에 있다.

처음 해 보는 사람은 시작하기 전에 [quickstart-record.md](quickstart-record.md)를 열어 두고, 단계마다 시각과 막힌 곳을 적는다(DOC-001).

## 0. 준비 (5분)

| 필요한 것 | 내용 |
| --- | --- |
| 서버 | Linux x86-64 또는 arm64, 코어 2개 이상. 아래에서 서버 주소를 `SERVER_IP`라고 쓴다 |
| 설치 방법 하나 | Docker(컨테이너 경로, 1장) 또는 systemd(2장) |
| 소프트폰 | Linphone, Zoiper 등. 서버에 UDP로 닿는 PC나 휴대폰. 그 주소 대역을 `PHONE_NET`(예: `10.1.0.0/16`)이라고 쓴다 |
| 열 포트 | UDP·TCP 5060(SIP), UDP 20000~29999(RTP). 관리 포트 9090·9091은 열지 않는다(서버 안에서만 쓴다) |

방화벽을 쓰면 위 포트를 연다. 예: `sudo ufw allow 5060 && sudo ufw allow 20000:29999/udp`.

## 1. 컨테이너로 띄우기 (10분)

이미지를 받거나 만든다. 첫 릴리스(`v0.6.0`, D-58 ①) 전에는 저장소에서 만든다.

```
git clone https://github.com/kchul199/sipstack && cd sipstack
deploy/docker/build.sh                 # sipstack-vbgw, sipstack-vbgw-media, sipstack-sipproxy
# 릴리스 뒤: docker pull ghcr.io/kchul199/sipstack-vbgw:0.6.0 (vbgw-media도 같다)
```

미디어 프로세스를 먼저, 시그널링을 그다음에 띄운다. RTP 포트가 많아서 host 네트워크로 띄운다.

```
docker run -d --name vbgw-media --network host --restart on-failure:5 --stop-timeout 30 sipstack-vbgw-media \
  -listen 127.0.0.1:7070 -media-ip SERVER_IP -rtp-min 20000 -rtp-max 29999 -admin 127.0.0.1:9091
docker run -d --name vbgw --network host --restart on-failure:5 --stop-timeout 330 sipstack-vbgw \
  -listen SERVER_IP:5060 -trusted-peers PHONE_NET -media 127.0.0.1:7070 -admin 127.0.0.1:9090
```

- 내릴 때는 `docker stop vbgw && docker stop vbgw-media` 순서다. `--stop-timeout`은 드레인(`-drain-agent` 5분 + 안내 30초)을 다 기다리게 한다. 기본 10초면 진행 중 호가 안내도 CDR도 없이 잘린다.
- `-bot`과 `-agent`를 주지 않았으므로 vbgw는 모든 호를 에코로 받는다.
- `-trusted-peers`는 INVITE를 보내도 되는 주소 대역이다. 소프트폰 대역을 넣지 않으면 호가 거절된다.
- CDR을 남기려면 vbgw에 `-cdr-dir /data/cdr`과 `-v /var/lib/sipstack/cdr:/data/cdr`를 더한다. 디렉터리 주인은 UID 65532여야 한다.

## 2. systemd로 띄우기 (10분, 1장 대신)

Go 1.24 이상으로 빌드하고 설치 스크립트를 돌린다.

```
git clone https://github.com/kchul199/sipstack && cd sipstack
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/vbgw ./cmd/vbgw-media ./cmd/sipproxy
sudo deploy/systemd/install.sh bin
```

`/etc/sipstack/vbgw-media.env`와 `/etc/sipstack/vbgw.env`의 `ARGS`에서 `192.0.2.10`을 `SERVER_IP`로, `192.0.2.0/24`를 `PHONE_NET`으로 바꾼 뒤 띄운다.

```
sudo systemctl enable --now vbgw-media vbgw
journalctl -u vbgw -u vbgw-media -f      # systemd의 Starting 줄 다음, 첫 JSON 줄에 버전이 나온다
```

내릴 때는 `sudo systemctl stop vbgw vbgw-media` 순서로 적는다. 시그널링이 먼저 멈춰야 진행 중인 호가 안내를 듣고 끝난다.

## 3. 떴는지 확인 (2분)

```
curl -s 127.0.0.1:9091/readyz     # ready
curl -s 127.0.0.1:9090/readyz     # ready. 아니면 본문이 원인이다(아래 6장)
curl -s 127.0.0.1:9090/metrics | grep sipstack_build_info
```

## 4. 호 걸기 (3분)

소프트폰에서 계정 없이(또는 "직접 IP 호출"로) `sip:echo@SERVER_IP:5060`에 건다.

- 처음 1초 동안 440 Hz 톤이 들리고(`vbgw-media -tone`, 기본 50프레임), 그 뒤로는 내 목소리가 되돌아온다.
- 끊은 뒤 `curl -s 127.0.0.1:9090/metrics | grep vbgw_calls`가 0으로 돌아온다.

여기까지 되면 빠른 시작은 끝이다.

## 5. 다음 단계

설정 예시는 `deploy/examples/`에 있다. 각 묶음의 env 파일을 `/etc/sipstack/`에 복사하고 주소를 바꾼다.

| 묶음 | 하는 일 |
| --- | --- |
| `bot` | 모든 호를 봇 엔진(WebSocket)으로. 시험용 봇은 `test/botengine` |
| `agent` | 모든 호를 상담사 PBX로 브리지하고 두 채널 녹취 |
| `register` | PBX에 트렁크로 등록하고 그 등록으로 호를 받는다 |
| `tls-srtp` | SIP over TLS, 두 레그 모두 SRTP |
| `browser` | 브라우저(WSS, ICE-lite, DTLS-SRTP) |
| `sbc` | 트렁크 규칙: 출발지, 동시 호·CPS 상한, 프로파일, 코덱 |

장비마다 맞출 점은 [interop.md](interop.md)에 있다.

## 6. 막힐 때

| 증상 | 확인 | 조치 |
| --- | --- | --- |
| vbgw가 바로 끝남(종료 코드 2) | `docker logs vbgw` 또는 `journalctl -u vbgw`의 마지막 줄 | 그 줄이 잘못된 플래그를 말한다. 흔한 것: loopback이 아닌 `-listen`에 `-trusted-peers` 없음 |
| vbgw-media가 끝남(`-media-ip`) | 로그 마지막 줄 | `-media-ip`는 이 서버의 실제 주소여야 한다. 0.0.0.0은 안 된다 |
| `/readyz`가 `no media process` | vbgw-media가 떠 있는지, `-media`와 `-listen` 주소가 같은지 | vbgw-media를 먼저 띄운다 |
| 소프트폰이 거절됨(4xx) | `curl -s 127.0.0.1:9090/metrics \| grep refused` | 소프트폰 주소가 `-trusted-peers`에 없다 |
| 연결은 되는데 소리가 없음 | 서버에서 `ss -ulpn \| grep vbgw-media`, 방화벽의 RTP 범위 | UDP 20000~29999가 막혔거나, 소프트폰이 NAT 뒤에서 사설 주소를 SDP에 적었다. 소프트폰의 STUN·ICE를 끈다 |
| 30초 뒤 끊김 | CDR `cause`가 `media_lost`, 로그 `no media on` | 우리 쪽으로 RTP가 오지 않는다. 위와 같다 |
