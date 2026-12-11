# 4. 설치와 운영

원본: 저장소 `docs/quickstart.md`(빠른 시작), `docs/runbook.md`(운영 런북), `docs/sizing.md`(크기 산정), `docs/flags.md`(플래그 표), `docs/interop.md` 4장(장비별 연동 안내), `deploy/examples`(설정 예시). 명령과 값은 원본을 따른다.

## 4.1 받기

| 형태 | 내용 |
| --- | --- |
| 컨테이너 이미지 | `ghcr.io/kchul199/sipstack-{vbgw,vbgw-media,sipproxy}:0.6.0`(v0.6.0 태그 뒤). distroless nonroot, 16~18 MB |
| 실행 파일 | GitHub 릴리스의 `sipstack-v0.6.0-linux-{amd64,arm64}.tar.gz`, `sha256sums.txt` |
| systemd | `deploy/systemd`의 단위 파일, env 파일, `install.sh` |
| 설정 예시 | `deploy/examples`: 봇, 상담사 브리지, 트렁크 등록, TLS와 SRTP, 브라우저, SBC 규칙 |

모든 실행 파일은 `-version`으로 판을 보여 준다.

## 4.2 빠른 시작 (30분)

`docs/quickstart.md`를 따른다. 순서만 적는다.
1. 준비(Linux 서버, 포트).
2. 컨테이너 또는 systemd로 vbgw-media, vbgw를 띄운다.
3. `/readyz` 두 개, 지표 `sipstack_build_info`로 떴는지 본다.
4. 소프트폰이나 `sipsim`으로 에코 호를 건다. CDR이 남는지 본다.

해 보면 `docs/quickstart-record.md` 양식에 걸린 시간과 막힌 곳을 적어 준다. 막힌 곳은 문서를 고친다.

## 4.3 시작과 종료

- 시작: **vbgw-media 먼저**, 그다음 vbgw.
- 종료: **vbgw 먼저**, 끝난 뒤 vbgw-media. 종료 안내를 미디어 프로세스가 틀기 때문이다. systemd는 `systemctl stop vbgw vbgw-media`.
- 드레인(SIGTERM 또는 `POST /drain`): 새 호는 503 + Retry-After. 봇 호는 봇에 마무리를 알리고, 상담사 브리지는 REFER + Replaces로 넘긴다. 남은 호는 60초, 120초, 5분 단계로 안내 뒤 끊는다. 컨테이너 유예는 330초 이상.
- 롤링 교체: 한 번에 한 노드. SIGTERM → 앞단이 뺐는지 확인 → 새 판 → `/readyz` 200 확인 → 다음 노드.
- 설계상 잃는 것: 죽은 vbgw의 진행 중 호, 죽은 미디어 프로세스의 호. 호를 다른 노드로 옮기는 기능은 없다(D-19).

## 4.4 상태 확인

| 엔드포인트 | 뜻 |
| --- | --- |
| `/healthz` | 프로세스가 살아 있음 |
| `/readyz` | 새 호를 받을 수 있음. 503이면 본문이 원인(`no media process`, `media full or draining`, `overloaded`, `no bot engine`, `registration <트렁크>`) |
| `/metrics` | Prometheus 텍스트 |
| 관리 API(토큰) | `/calls`, `/config`, `/reload`, `/drain` |

관리 포트는 루프백이나 관리망에만 연다.

## 4.5 경보 출발점

| 지표 | 경보 |
| --- | --- |
| `/readyz`가 2분 넘게 503 | 경고 |
| `vbgw_media_up` 감소 | 경고 |
| `vbgw_registered{trunk}` 0이 5분 | 위험 |
| `sip_tls_cert_expiry_seconds` < 14일 | 경고 |
| `vbgw_media_dtls_cert_expiry_seconds` < 3일 | 경고, 그 vbgw-media 롤링 재시작 |
| `vbgw_bot_connect_failed_total`, `vbgw_bot_lost_total` 증가 | 경고 |
| DTLS 핸드셰이크 실패 비율 > 5 % | 경고 |
| `cdr_*` 쓰기 실패·버림 | 위험 |
| 고루틴·fd가 호 수와 따로 계속 늘어남 | 경고(누수 의심) |

증상별 조치표와 키·토큰·인증서 교체 절차는 `docs/runbook.md` 3장, 5장에 있다.

## 4.6 크기 산정

| 항목 | 값 | 측정 |
| --- | --- | --- |
| 봇 호 하나의 미디어 CPU | 코어 하나의 약 0.21~0.39 % | 2코어 VM(실제보다 클 수 있음) |
| 봇 호 하나의 미디어 메모리 | 약 100~140 KB | 같음 |
| 코어 하나당 봇 호 | 약 400~450 | 같음 |
| SRTP 추가 비용 | 호 1,000개에 코어 약 10 % | M5 측정 |
| DTLS 핸드셰이크 한 쌍 | 약 0.35 ms, 61 KB | Apple M3 Pro |
| 기본 상한 | vbgw 500호, vbgw-media 1,000레그 | PRF-003 |

4코어 노드에서 미디어 프로세스에 코어 3개를 주면 봇 호 약 1,200~1,300개다. 더 받으려면 실측한 뒤 두 상한을 함께 올리고 미디어 프로세스를 늘린다. 실서버 값은 Linux 서버에서 다시 잰다.

## 4.7 개인정보

로그, 지표, CDR에는 번호, URI 사용자부, 토큰, 키가 가려져 남는다. 원번호가 필요하면 CDR `-cdr-raw-numbers`를 켠다(운영 정책을 따른다). `-log debug`는 가린 메시지 덤프까지 쓰므로 장애를 볼 때만 잠깐 켠다.
