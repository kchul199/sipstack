# 요구사항: M3 이후 기능 단위 목록

원래 `docs/requirements.md`의 장 번호를 그대로 둔다. 목차는 [README.md](README.md).

## 6. M3 이후 기능 단위 목록

M3 이후는 대상 장비와 목표 규모가 정해진 뒤에 세분화하는 것이 맞다. 여기서는 세분화할 묶음만 남긴다. 세분화 시점은 직전 마일스톤 게이트 4주 전을 제안한다(일정 문서의 재산정 시점과 함께 정한다).

| 마일스톤 | 세분화할 묶음 | 접두어(예정) |
| --- | --- | --- |
| M3 | SDP 파서·작성(RFC 8866, 구현), Offer/Answer(early, delayed, re-INVITE, hold, 구현), 100rel·PRACK(RFC 3262), UPDATE(RFC 3311), Session Timer(RFC 4028) | SDP, OAN, PRK, UPD, SST |
| M3 | RTP/RTCP, 지터 버퍼, G.711, DTMF(RFC 4733), 릴레이와 latching, 미디어 제어 API | RTP, RTC, JIT, COD, DTM, REL |
| M4 | registrar 확장(Path), proxy 검증·대상 결정·포킹·CANCEL 전파·Record-Route·Timer C, stateless proxy, resolver(RFC 3263) | PRX, FRK, RSV |
| M4 | B2BUA 레그 매핑, B-leg Call-ID 샤드 규칙, 미디어 앵커링, REFER와 Replaces, 소크·누수 점검, HA 1단계 | B2B, ANC, RFR, SOK, HAA |
| M5 | TLS, WebSocket, SRTP, DTLS-SRTP와 ICE | TLS, WSK, SRT, ICE |
| M5 | SBC 정책 단계(수용 제어, 신뢰 경계, 헤더 정규화, 번호 변환, 토폴로지 은닉, 미디어 정책), CDR, 관리 API, 벤더 호환 프로파일 | SBC, CDR, ADM, CMP |
| M3 | PRACK 세부: RSeq 증가, RAck 검증, T1부터 두 배씩 64×T1까지 재전송, 앞선 신뢰성 응답이 확인되기 전 다음 응답 금지, UAC의 RSeq 순서 검사. UAS는 일치하는 응답이 없는 PRACK을 481로 거부하고, non-2xx 최종 응답은 확인 전에도 보내며 2xx는 SDP가 든 신뢰성 응답이 확인된 뒤에 보낸다. 64×T1 안에 PRACK이 없으면 5xx로 거부한다(RFC 3262 §3, 원문 확인) | PRK |
| M4 | 샤드 간 조회 이벤트(Replaces, Join): 조회 요청과 결과 이벤트, 대상이 없을 때 481 처리, 다른 샤드 상태의 직접 접근 금지 | XSH |
| M5 | TLS 세부: 1.2와 1.3 지원, 재협상과 0-RTT 불허, 암호 스위트 허용 목록, SAN 도메인 대조(RFC 5922), 클라이언트 인증서 폐기 확인, SIPS 규칙(RFC 5630) | TLS |
| M5 | Outbound(RFC 5626 flow 토큰, ob 파라미터)와 keepalive 정책 | OUT |
| M1 전 | RFC 지원 매트릭스 문서(설계서 13장). ID는 매기지 않고 리뷰어가 존재와 내용을 확인한다 | 문서 |

### 6.1 M4 resolver(RSV) 세부 항목 (초안, M4 착수 때 확정)

**2026-12-02 확정본은 [m4.md](m4.md) 11.1이다. 아래 표는 기록으로 남기며 reqcheck는 m4.md의 행을 읽는다(같은 ID가 두 파일에 있어도 하나로 센다).**

M2의 TCP-016은 **응답 경로**(RFC 3263 §5)만 닫았다(`transport.DestResolver`, 표준 라이브러리 `net.Resolver`, NAPTR 없음). **요청 경로**(§4)는 M4에서 아래 항목으로 한다. 아직 reqcheck 대상이 아니다(접두어 RSV는 M4에서 켠다).

| ID | 요구사항 | 근거 | 검수 | 합격 기준 |
| --- | --- | --- | --- | --- |
| RSV-001 | 요청의 목적지(Route 맨 위, 없으면 Request-URI)가 숫자 IP이면 조회 없이 그 주소와 포트(없으면 전송의 기본 포트)로 보낸다 | RFC 3263 §4.2 | U | DNS 호출 0건 |
| RSV-002 | URI에 `transport` 매개변수가 있으면 그 전송을 쓴다 | §4.1 | U | 지정한 전송으로 시도 |
| RSV-003 | `transport`가 없고 숫자 IP이면 SIP는 UDP, SIPS는 TCP(TLS)를 쓴다. 이름이고 포트가 명시되면 같은 기본 전송을 쓴다 | §4.1 | U | 전송 선택 표 |
| RSV-004 | 이름과 포트가 있으면 SRV 없이 A/AAAA를 조회한다. 포트 5060을 명시해도 같다 | §4.2 | U | SRV 질의 0건 |
| RSV-005 | 이름만 있고 전송이 없으면 NAPTR(`SIP+D2U`, `SIP+D2T`, `SIPS+D2T`)을 조회해 order·preference 순으로 쓴다. SIPS URI는 SIPS 서비스만 남기고, 지원하지 않는 전송은 버린다 | §4.1 | U | 필터와 정렬 결과 |
| RSV-006 | NAPTR이 없으면 지원하는 전송마다 SRV(`_sip._udp`, `_sip._tcp`, `_sips._tcp`)를 조회한다 | §4.1 | U | 질의 순서 |
| RSV-007 | SRV도 없으면 SIP는 UDP, SIPS는 TCP로 A/AAAA를 조회하고 기본 포트를 쓴다 | §4.1, §4.2 | U | 기본 포트로 시도 |
| RSV-008 | SRV는 priority 오름차순, 같은 priority 안에서는 weight 가중 무작위로 정렬한다(RFC 2782). 대상이 `.`이면 그 서비스가 없다고 본다 | §4.2, RFC 2782 | U | 가중 분포, `.` 처리 |
| RSV-009 | A/AAAA는 IPv4 먼저, IPv6 나중으로 시도한다(결정 D-12). 동시 시도(Happy Eyeballs, RFC 8305)는 실장비 요구가 생기면 검토한다 | 결정 D-12 | U | 시도 순서 |
| RSV-010 | 503, 전송 실패(연결 실패), Timer B/F 만료는 실패로 보고 다음 서버를 시도한다. 새 시도는 Via branch만 다른 같은 요청이고 새 트랜잭션이다 | §4.3 | U | 실패 주입 뒤 다음 서버로 새 branch의 요청 |
| RSV-011 | 한 트랜잭션에서 서버 하나에 닿으면 재전송, 비2xx INVITE 응답의 ACK, CANCEL을 그 서버로 보낸다. 2xx의 ACK는 별도 트랜잭션이라 다시 찾아도 된다 | §4 | U | 같은 주소로 고정 |
| RSV-012 | DNS TTL을 지킨다(자체 DNS 코덱이 있을 때). 실패한 이름은 음성 캐시(RFC 2308)하고, 실패한 서버는 일정 시간 건너뛰되 영구히 두드리지 않고 시간이 지나면 다시 쓴다 | §2 | U | 가상 시계로 만료·재시도 |
| RSV-013 | NAPTR과 TTL을 위해 자체 DNS 코덱을 만든다(UDP 질의, TC 비트 시 TCP 재질의, 이름 압축, 질의 ID 무작위, 원본 주소 확인). 외부 라이브러리는 쓰지 않는다 | 프로젝트 원칙 | U, F | 코덱 단위 시험과 퍼저 |
| RSV-014 | 모든 조회는 샤드 밖 일꾼에서 하고 결과는 샤드로 되돌려 보낸다. 샤드를 막는 호출은 0건이다 | 설계서 5 | U | 느린 DNS에서도 샤드가 이벤트를 처리한다 |
| RSV-015 | 조회에 상한을 둔다: 요청당 질의 수, 대상·주소 수, 전체 제한 시간(Timer B 안), 일꾼 수, 초당 조회 수 | 설계서 5 | U | 상한 직전 수행, 초과 거부 |
| RSV-016 | NAPTR에 SIPS가 있던 도메인에서 사라지면 다운그레이드 가능성으로 경고하고 거부할 수 있다 | §7 | U | 경고와 거부 |
| RSV-017 | stateless proxy는 같은 우선순위 레코드의 결정적 순서(예: 이름 정렬)를 쓴다 | §4.4 | U | 같은 입력에 같은 순서 |
| RSV-018 | UAC가 `NextHop` 주소 대신 URI를 받는다(Route와 Request-URI에서 목적지 결정). 이름 목적지를 표현하도록 `transport.Addr`와 `Stack.Send`를 넓힌다 | 설계 변경 | U | URI로 호를 건다 |
| RSV-019 | 요청이 UDP MTU 근처로 크면 TCP로 바꿔 보낸다(TCP-012 연결). Via 전송 종류가 요청마다 달라진다 | RFC 3261 §18.1.1 | U | 크기별 전송 |
| RSV-020 | 응답 경로(M2)와 요청 경로가 같은 resolver, 캐시, 상한을 공유한다 | 설계 | U | 한 캐시를 두 경로가 쓴다 |
| RSV-021 | DNS 서버가 여러 대일 때 장애 시 다음 서버를 쓰고 모두 실패하면 오류로 처리한다 | 운영 | U | 서버 하나 장애 주입 |
| RSV-022 | 실제 SRV·NAPTR 레코드가 있는 DNS 환경에서 호가 성립한다 | RFC 3263 | L | 실장비 시험 |

검토한 쟁점(2026-11-19): NAPTR은 표준 라이브러리에 없어 RSV-013이 필요하다. 응답 경로는 Via의 전송이 정해져 있어 NAPTR 없이 가능했다. 요청 경로는 `transport.Addr`가 IP만 표현하는 구조 때문에 RSV-018의 인터페이스 변경이 선행한다.
