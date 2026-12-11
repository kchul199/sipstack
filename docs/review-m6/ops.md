# M6 검수: 서비스 운영 관점

검수일 2026-12-11. 기준 커밋 `aeea641`, 범위 `git diff ea0b582 aeea641`. 원본은 바꾸지 않았다. 재현은 `/tmp/opsv6a`(macOS 빌드), `/tmp/opsv6q`(Debian 12 + systemd 252 컨테이너), 로컬 Docker 이미지 빌드(`deploy/docker/build.sh opsv6`)에서 했다.

## 판정

**조건부 승인.** P0 0건, P1 2건, P2 6건.

P1 두 건은 모두 systemd 단위에서 생긴다. 잘못된 설정으로 종료 코드 2가 나면 끝없이 다시 시작한다(V1). `-instance-file` 기본값은 단위의 읽기 전용 루트에 쓰려다 실패한다(V2). 둘 다 단위 파일에 몇 줄을 더하면 고쳐진다.

## 확인 범위

- 패키징: `deploy/docker/Dockerfile`, `build.sh`, `.dockerignore`, `deploy/systemd/*`, `deploy/examples/*`, `.github/workflows/release.yml`, `ci.yml`(images, examples 단계), `docs/releases/README.md`
- 문서: `docs/quickstart.md`, `docs/runbook.md`, `docs/flags.md`(DTLS·version 줄), `docs/interop.md` 4장, `docs/soak.md`
- 코드: `cmd/vbgw`, `cmd/vbgw-media`, `cmd/sipproxy`의 새 플래그와 지표, `internal/buildinfo`, `internal/rtmetrics`, `obs/admin.go`, `b2b/rekey.go`, `b2b/events.go`, `mediasrv/server.go`(dtlsDone), `media/dtls.go`, `dtls/crypto.go`, `tools/soak`, `test/perf/minisoak.sh`, `soakwatch.sh`
- 실행한 것:
  - 새 플래그 종료 코드: `-dtls bogus`, `-dtls-timeout 0`, `-dtls-max-handshakes -1`은 모두 종료 코드 2. `-version`은 종료 코드 0(세 실행 파일, 이미지 안에서도).
  - vbgw-media `/metrics` 수집: `vbgw_media_dtls_*` 7계열, `sipstack_build_info`, `go_*`, `process_open_fds`, `vbgw_media_ports_in_use`, `vbgw_bot_sessions`가 나오고 TYPE 중복이 없다.
  - systemd 컨테이너: `install.sh`, `enable --now`, 정순·역순 정지, 미디어만 재시작, 잘못된 플래그 재시작, 등록 + Outbound 기본 instance 파일.
  - 이미지 빌드: 세 이미지 16.3~18.1 MB, USER 65532:65532, WORKDIR `/home/nonroot`, VOLUME 없음.
  - runbook·soak·quickstart·interop에 나오는 지표 이름을 Go 소스와 모두 대조했다. 없는 이름은 없다(interop의 `media_encryption`은 Asterisk 설정 키).

## 지적

| ID | 심각도 | 파일:줄 | 내용 |
| --- | --- | --- | --- |
| V1 | P1 | `deploy/systemd/*.service:19-20`, `docs/quickstart.md:31-33` | 종료 코드 2(잘못된 플래그)에도 `Restart=on-failure`가 끝없이 다시 띄운다 |
| V2 | P1 | `deploy/systemd/vbgw.service`, `cmd/vbgw/main.go:113` | `-instance-file` 기본값 `vbgw.instance`가 상대 경로다. 단위의 작업 디렉터리 `/`는 `ProtectSystem=strict`로 읽기 전용이라, Outbound 등록이 하나라도 있으면 시작하지 못한다 |
| V3 | P2 | `cmd/vbgw/main.go:551-605`, `b2b/b2b.go:111-112` | b2b의 `Rekeys`, `RekeyFailed`, `DTLSFailed`를 `/metrics`로 내보내지 않는다 |
| V4 | P2 | `cmd/vbgw-media/main.go:94`, `docs/runbook.md:81` | DTLS 인증서는 30일 유효인데, 만료를 알리는 지표·경고도 다시 만드는 동작도 없다 |
| V5 | P2 | `docs/quickstart.md:25` | 릴리스 이미지 태그는 `0.6.0`인데 quickstart는 `:v0.6.0`으로 받으라고 한다 |
| V6 | P2 | `docs/runbook.md:22` | 역순 정지 설명이 틀렸다("동시에 내려간다"). 실제로는 미디어가 먼저 내려간다 |
| V7 | P2 | `.github/workflows/release.yml:9,25-29,65` | 릴리스가 lint·reqcheck·smoke 없이 아무 커밋의 태그로 돈다. 옛 판의 패치 태그도 `latest`를 덮어쓴다 |
| V8 | P2 | `docs/quickstart.md:31-35`, `docs/runbook.md:23` | 컨테이너 빠른 시작에 정지 유예가 없다. 기본 `docker stop`은 10초 뒤 SIGKILL이라 드레인이 잘린다 |

### V1 (P1) 잘못된 설정으로 끝없이 다시 시작

**재현**: systemd 컨테이너에서 `/etc/sipstack/vbgw.env`의 `ARGS` 앞에 `-dtls bogus`를 넣고 `systemctl restart vbgw`를 했다. 25초 뒤 상태는 `NRestarts=11`, `SubState=auto-restart`, journal에 `-dtls: accept or off`가 12번 찍혔다. `RestartSec=2s`라서 기본 시작 제한(10초에 5번)에 걸리지 않으므로 계속 돈다.

프로젝트 규칙상 종료 코드 2는 "설정을 고쳐야 한다"는 뜻이다. 다시 띄워도 결과는 같다. 단위는 `failed`가 아니라 `activating`으로 보이므로 감시가 "죽음"을 잡지 못한다. 첫 줄을 보여 주는 journal은 같은 줄로 덮인다. 컨테이너 빠른 시작의 `--restart on-failure`도 같다(Docker는 백오프가 있지만 멈추지 않는다). 종료 코드 3(panic 한도)만 다시 시작해야 한다.

Before (`vbgw.service`, `vbgw-media.service`, `sipproxy.service`):
```ini
Restart=on-failure
RestartSec=2s
```
After:
```ini
Restart=on-failure
RestartSec=2s
# 2: a bad flag or file; restarting gives the same result (fix the env file)
RestartPreventExitStatus=2
```
`quickstart.md` 1장은 `--restart on-failure:5`로 바꾸고, 6장 "종료 코드 2" 줄에 "systemd는 다시 띄우지 않는다. 고친 뒤 `systemctl restart`"를 더한다.

### V2 (P1) 기본 instance 파일을 쓸 수 없다

**재현**: 같은 컨테이너에서 `vbgw.env`에 `-register /etc/sipstack/register.json`만 더했다(`outbound: true`, `-instance-file`는 주지 않음). vbgw는 `-register: open vbgw.instance: read-only file system`로 종료 코드 2가 됐고, V1 때문에 계속 다시 시작했다.

단위에 `WorkingDirectory`가 없어 작업 디렉터리가 `/`다. `ProtectSystem=strict`이므로 `ReadWritePaths=/var/lib/sipstack` 밖은 쓸 수 없다. `deploy/examples/register/vbgw.env`는 `-instance-file /var/lib/sipstack/vbgw.instance`를 적어 두었으므로 예시대로 하면 된다. 하지만 기본 `vbgw.env`에 `-register`만 더한 운영자는 막힌다. 컨테이너에서는 `/home/nonroot/vbgw.instance`에 써지지만 컨테이너를 새로 만들 때마다 instance id가 바뀐다. 그러면 레지스트라에 옛 flow 바인딩이 Expires 동안 남는다(RFC 5626 §4.1).

Before (`vbgw.service`):
```ini
StateDirectory=sipstack
```
After (세 단위 모두. 상대 경로 파일은 모두 상태 디렉터리에 놓인다):
```ini
StateDirectory=sipstack
WorkingDirectory=/var/lib/sipstack
```
`quickstart.md` 1장의 컨테이너 예시에는 `-v /var/lib/sipstack:/data -instance-file /data/vbgw.instance`를 등록 묶음 설명과 함께 적는다.

### V3 (P2) 재키·DTLS 실패 수를 vbgw가 내보내지 않는다

`b2b.Stats.Rekeys`, `RekeyFailed`, `DTLSFailed`(`b2b/b2b.go:111-112`)는 값이 늘지만 `gwCollector`(`cmd/vbgw/main.go:551-556`)의 목록에 없다. grep으로도 다른 곳에서 읽는 데가 없다. DTLS는 미디어 쪽 `vbgw_media_dtls_handshakes_total{result}`로 볼 수 있다. 하지만 SDES 재키(SRT-026)가 거절되면 운영자가 알 길이 없다. 거절이 계속되면 키 한도에서 소리가 끊기고, 그때서야 미디어의 `vbgw_media_srtp_key_limit_total`이 는다.

Before (`cmd/vbgw/main.go`):
```go
var ls [20]uint64
...
x.Farewells.Load(), x.TransfersRefused.Load(), x.ReplacesRefused.Load(), x.InfoDigits.Load(), x.InfoDigitsSent.Load()} {
```
After:
```go
var ls [23]uint64
...
x.Farewells.Load(), x.TransfersRefused.Load(), x.ReplacesRefused.Load(), x.InfoDigits.Load(), x.InfoDigitsSent.Load(),
	x.Rekeys.Load(), x.RekeyFailed.Load(), x.DTLSFailed.Load()} {
...
	{"vbgw_srtp_rekeys_total", "SDES re-keying re-INVITEs sent (SRT-026)", ls[20]},
	{"vbgw_srtp_rekey_failed_total", "SDES re-keying refused or failed; the old keys go on to their limit", ls[21]},
	{"vbgw_dtls_failed_calls_total", "calls ended for a failed or closed DTLS association (DTL-009)", ls[22]},
```
runbook 3장의 "SRTP 호 잡음·끊김" 줄에 `vbgw_srtp_rekey_failed_total`을 더한다.

### V4 (P2) DTLS 인증서 31일째

`dtls.NewCertificate(30 * 24 * time.Hour)`는 프로세스가 시작할 때 한 번만 불린다(`cmd/vbgw-media/main.go:94`). 31일째에도 같은 인증서를 계속 쓴다. 우리 쪽 `dtls/handshake.go:283`은 상대 인증서의 기간을 보지 않고 fingerprint만 본다. 브라우저도 WebRTC에서는 대개 fingerprint만 보지만, 이 환경에서 확인하지는 않았다. runbook 5장은 "30일보다 오래 띄우지 않는다"고만 적었다. 이를 지키게 하는 장치가 없다. 지표도 로그도 없고, `Restart=on-failure`는 정상 실행 중인 프로세스를 바꾸지 않는다. 롤링 교체가 30일을 넘기면 운영자는 모른다.

Before (`cmd/vbgw-media/main.go`의 `mediaMetrics`):
```go
put("vbgw_media_calls", "gauge", "legs held", float64(srv.Calls()))
```
After (인증서의 NotAfter를 `dtls.Certificate`에 두고 내보낸다):
```go
put("vbgw_media_dtls_cert_expiry_seconds", "gauge", "seconds until the DTLS certificate's NotAfter (DTL-008)", time.Until(srv.DTLSCertNotAfter()).Seconds())
```
runbook 4장 경보 표에 `vbgw_media_dtls_cert_expiry_seconds < 3일`(경고, 그 노드를 롤링 교체)을 더한다. 인증서를 하루마다 다시 만들어 새 레그부터 쓰는 방법도 있다. 하지만 동작이 바뀌는 일이므로 `decisions.md`에 제안으로 둔다.

### V5 (P2) 릴리스 이미지 태그가 문서와 다르다

`release.yml:65`는 `-t "$img:${GITHUB_REF_NAME#v}"`로 `0.6.0` 태그를 올린다. `docs/releases/README.md:35`도 `:X.Y.Z`라고 적었다. 그런데 `quickstart.md:25`는 다음과 같아서 첫 릴리스 날 그대로 치면 `manifest unknown`이 난다.

Before:
```
# 릴리스 뒤: docker pull ghcr.io/kchul199/sipstack-vbgw:v0.6.0 (vbgw-media도 같다)
```
After:
```
# 릴리스 뒤: docker pull ghcr.io/kchul199/sipstack-vbgw:0.6.0 (vbgw-media도 같다. 태그에 v가 없다)
```

### V6 (P2) 역순 정지 설명

**재현**: `systemctl stop vbgw-media vbgw` 결과 `Stopped vbgw-media` 00:30:32.548, `Stopped vbgw` 00:30:32.854였다. 미디어가 먼저 끝났다. 단위 주석(`vbgw.service:4-5`)은 맞게 적었지만 runbook은 다르게 적었다.

Before (`docs/runbook.md:22`):
```
| systemd | `systemctl stop vbgw vbgw-media`(이 순서로 적는다. 반대로 적으면 동시에 내려간다) |
```
After:
```
| systemd | `systemctl stop vbgw vbgw-media`(이 순서로 적는다. 반대로 적으면 vbgw-media가 먼저 내려가 진행 중 호가 안내 없이 끊긴다) |
```

### V7 (P2) 릴리스 작업의 검사와 `latest`

`release.yml`은 `v*.*.*` 태그만 보고 돈다. main에 있는 커밋인지 보지 않는다. 검사도 vet, gofmt, race 시험뿐이다. CI의 golangci-lint, `reqcheck -strict`, 스모크, 예시 묶음 스모크는 빠졌다. 또 모든 태그가 `latest`를 덮어쓰므로, `v0.6.1` 뒤에 `v0.5.9` 패치를 내면 `latest`가 옛 판이 된다.

Before:
```yaml
      - name: checks
        run: |
          go vet ./...
          test -z "$(gofmt -l .)"
          go test -race -count=1 ./...
```
After:
```yaml
      - name: tag is on main
        run: git merge-base --is-ancestor "$GITHUB_SHA" origin/main
  ci:
    uses: ./.github/workflows/ci.yml   # ci.yml에 on: workflow_call 추가
  release:
    needs: ci
```
CI 전체(lint, reqcheck, 스모크, images)를 `workflow_call`로 재사용하면 검사 목록을 두 곳에서 따로 관리하지 않아도 된다. `latest`는 가장 높은 판일 때만 붙인다(`git tag --sort=-v:refname | head -1`과 같을 때).

### V8 (P2) 컨테이너 정지 유예

`quickstart.md` 1장은 `docker run`만 보여 준다. 기본 `docker stop`은 10초 뒤 SIGKILL이다. 그래서 vbgw의 드레인(최대 5분 30초)이 잘리고, 진행 중 호는 안내도 BYE도 CDR도 받지 못한다. runbook 2장은 `-t 330`을 적었지만 빠른 시작에서 띄운 사람은 그걸 모른다.

Before (`quickstart.md:33`):
```
docker run -d --name vbgw --network host --restart on-failure sipstack-vbgw \
```
After:
```
docker run -d --name vbgw --network host --restart on-failure:5 --stop-timeout 330 sipstack-vbgw \
```
vbgw-media에도 `--stop-timeout 30`을 준다. 내릴 때의 순서(`docker stop vbgw && docker stop vbgw-media`)도 2장처럼 한 줄 적는다. Dockerfile에 `STOPSIGNAL SIGTERM`을 적어 두면 뜻이 분명해진다(기본과 같다).

## 문제없음 확인

- 새 플래그: `vbgw -dtls`(accept/off 외 종료 코드 2), `vbgw-media -dtls-timeout`·`-dtls-max-handshakes`(0 이하 종료 코드 2), `-bot-rate`(8000/16000 외 종료 코드 2), `-version`(세 실행 파일 종료 코드 0, 다른 플래그가 틀려도 먼저 처리). 모두 기본값이 있고 `docs/flags.md`에 실렸다. `-admin` 주소 오류도 이제 시작 때 종료 코드 2다(세 실행 파일).
- `sipstack_build_info`와 런타임 지표: `obs.NewAdmin`이 모든 프로세스(vbgw, sipproxy, echobot 등)에 붙인다. vbgw-media는 따로 내보낸다. 첫 로그 줄이 버전이다(journal로 확인). 이미지 안의 버전은 build-arg로 `devel+aeea6416af00`이 찍혔다. 로컬 `go build`는 VCS 도장을 쓴다(이 작업 트리에서는 git 연결 때문에 다른 커밋과 `-dirty`가 찍혔다. 이는 검수 환경 탓이고 제품 결함은 아니다).
- DTLS 지표: `result` 7종이 `dtls.Result`와 `dtlsDone`의 분류와 맞는다. `in_progress`, `waited`, `wait_dropped`, `dropped`가 있다. 실패 로그는 vbgw의 `b2b: call failed`/`call ended`에 `reason="dtls <원인> <mid>"`로 남는다. BYE Reason 488도 runbook 3장 설명과 맞는다. 로그에 번호나 키 재료가 없다(fingerprint만 SDP에 실린다).
- runbook 3·4장의 지표 이름은 모두 코드에 있다(`sip_tls_handshake_failed_total`, `sip_tls_cert_expiry_seconds`, `vbgw_media_srtp_*`, `vbgw_media_record_*`, `vbgw_bot_*`, `vbgw_registered` 등). 증상과 조치도 코드 동작과 맞다.
- systemd: 정순 정지에서 vbgw가 먼저 끝난다. `TimeoutStopSec`는 vbgw 6분(드레인 단계 상한 `-drain-agent` 5분, 안내 포함), vbgw-media 7분(`-drain` 6분), sipproxy 60초(`-drain` 32초)로 모두 드레인보다 길다. `KillMode=mixed`이므로 SIGTERM은 주 프로세스에만 간다. vbgw-media만 재시작해도 vbgw `/readyz`는 바로 `ready`로 돌아왔다.
- `LimitNOFILE=65536`은 RTP 범위 10,000포트(RTP+RTCP 최대 1만 개 소켓)와 1시간 소크의 vbgw-media fd 1,061을 넉넉히 넘는다.
- 쓰기 경로: CDR `/var/lib/sipstack/cdr`(install.sh가 만들고 `ReadWritePaths` 안), 녹취 `/var/lib/sipstack/recordings`(`MkdirAll 0700`, 예시 그대로 동작), `UMask=0077`.
- `install.sh`: 다시 돌려도 기존 env 파일을 덮지 않는다. env는 0600 root, `/etc/sipstack`은 0750 root:sipstack이다. 실행 파일은 `install`이 새 파일로 바꾸므로 도는 중에 덮어도 안전하다.
- Dockerfile: distroless static nonroot, `-trimpath -buildid=`, 커밋 시각을 날짜로 쓴다(재현 빌드). `.dockerignore`가 `.git`·`docs`를 뺀다. CI images 단계(크기 30 MB 이하, USER, `-version`)가 실제 값(16~18 MB)과 맞다.
- 예시 묶음 6종: 주소 자리(192.0.2.x)와 경로가 install.sh의 디렉터리와 맞는다. CI `examples.py`가 기동을 본다.
- 소크 도구: `soak scrape`의 계열 14개가 모두 제품 코드에 있다. 레이블 합산 파싱, 실패한 수집은 건너뛰고 다음 주기에 다시 한다. CSV는 덧붙이므로 다시 시작해도 이어진다. `analyze`의 워밍업·창·idle 판정이 `soak.md` 3장 기준과 맞다. `soakwatch.sh`의 `ps -axo` 형식은 macOS와 Linux(Debian procps) 모두에서 동작함을 확인했다. 24시간 실행에서는 포트가 5393/5394가 아니어서 이름 대신 URL이 나오지만 읽는 데 지장은 없다.
- `interop.md` 4장: 랩 경로와 플래그가 실제 파일·플래그와 맞다.
