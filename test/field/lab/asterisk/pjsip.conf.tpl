; 로컬 시험 랩. up.sh 가 __EXTERNAL_IP__ 를 채워서 pjsip.conf 를 만든다 (직접 고치지 않는다).
; 시험 전용 계정이다. 이 랩의 포트를 인터넷에 열지 않는다.

[transport-udp]
type=transport
protocol=udp
bind=0.0.0.0:5060
; 트렁크 상대(echobot, SBC 모드면 SBC)만 '로컬'로 본다. 소프트폰은 Docker 게이트웨이를 통해 오므로 '외부'로 취급해 아래 외부 주소를 광고한다
local_net=__TRUNK_IP__/32
external_media_address=__EXTERNAL_IP__
external_signaling_address=__EXTERNAL_IP__

; ---- 소프트폰 계정 (Mac 의 소프트폰을 여기에 등록한다) ----
[1001]
type=endpoint
transport=transport-udp
context=lab-in
disallow=all
allow=ulaw,alaw
direct_media=no
dtmf_mode=rfc4733
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
; 소프트폰에게 알려 주는 미디어 주소를 직접 지정한다 (external_media_address 판단이 적용되지 않아 컨테이너 내부 IP 가 나간 적이 있다)
media_address=__EXTERNAL_IP__
auth=1001
aors=1001
callerid=Lab Phone <1001>

[1001]
type=auth
auth_type=userpass
username=1001
password=lab1001pw

[1001]
type=aor
max_contacts=1
remove_existing=yes

; ---- 상담사 계정 1002 (두 번째 소프트폰 또는 같은 소프트폰의 두 번째 계정) ----
[1002]
type=endpoint
transport=transport-udp
context=lab-in
disallow=all
allow=ulaw,alaw
direct_media=no
dtmf_mode=rfc4733
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
media_address=__EXTERNAL_IP__
auth=1002
aors=1002
callerid=Lab Agent <1002>

[1002]
type=auth
auth_type=userpass
username=1002
password=lab1002pw

[1002]
type=aor
max_contacts=1
remove_existing=yes

; ---- echobot 트렁크 (IP 기반, 등록 없음, 인증 없음) ----
[echobot]
type=endpoint
transport=__TRUNK_TRANSPORT__
; LAB_SECURE=1: sdes (RTP/SAVP with a=crypto, M5 SRT-025); otherwise no
media_encryption=__TRUNK_MEDIA_ENC__
context=lab-trunk   ; 트렁크에서 온 호(vbgw B 레그, echobot 전환·발신)는 lab-trunk 로. 7000·709X 로 되돌아가는 고리를 막는다
disallow=all
allow=ulaw,alaw
direct_media=no
dtmf_mode=rfc4733
aors=echobot
; 소프트폰의 hold 를 echobot 쪽에 re-INVITE(sendonly/recvonly)로 넘긴다. 없으면 Asterisk 가 hold 를 혼자 처리해서
; echobot 에는 아무 요청도 오지 않는다(요구사항 10.4-3 을 관찰할 수 없다)
moh_passthrough=yes
; 발신번호를 P-Asserted-Identity로 보낸다(M4 PAI-007). echobot 통계 줄의 caller_pai 가 늘면 성공
send_pai=yes
; 트렁크(vbgw B2BUA)가 보낸 PAI 를 발신번호로 쓴다. 없으면 상담사 1002 화면에 From 의 vbgw 가 보인다 (M4 S3)
trust_id_inbound=yes
; 선택 시험 (4.4장): 아래 줄의 ; 를 지우고 ./up.sh 를 다시 실행한다
;100rel=required          ; 신뢰성 임시 응답 필수 → PRACK 경로
;timers=always            ; Session Timer 를 항상 요구
;timers_sess_expires=90   ; 짧은 간격으로 갱신을 빨리 본다 (Min-SE 90 이상)

[echobot]
type=aor
contact=sip:__TRUNK_ADDR__

[echobot]
type=identify
endpoint=echobot
match=__TRUNK_MATCH__
