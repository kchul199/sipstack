import socket,struct,time,subprocess,re,sys
p=subprocess.Popen(['./echobot','-listen','127.0.0.1:5096','-media-ip','127.0.0.1','-rtp-min','46100','-rtp-max','46119','-log','off','-stats','0','-shards','1','-grace','0','-rx-timeout','2s'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
time.sleep(0.5)
sip=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sip.bind(('127.0.0.1',0)); sip.settimeout(2)
rtp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); rtp.bind(('127.0.0.1',0)); rtp.settimeout(0.002)
sp=sip.getsockname()[1]; rp=rtp.getsockname()[1]
sdp=f"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {rp} RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
def req(m,cseq,to="",body="",extra=""):
    h=f"{m} sip:echo@127.0.0.1:5096 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{sp};branch=z9hG4bK{m}{cseq}\r\nMax-Forwards: 70\r\nFrom: <sip:a@x>;tag=f1\r\nTo: <sip:echo@x>{to}\r\nCall-ID: c1@x\r\nCSeq: {cseq} {m}\r\nContact: <sip:a@127.0.0.1:{sp}>\r\n{extra}"
    if body: h+=f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}"
    else: h+="Content-Length: 0\r\n\r\n"
    return h.encode()
def rd():
    d,_=sip.recvfrom(4000); return d.decode()
try:
    sip.sendto(req("INVITE",1,body=sdp),('127.0.0.1',5096))
    r=[rd(),rd(),rd()]
    ok=r[-1]; assert '200' in ok.split('\r\n')[0]
    to=re.search(r'\r\nTo: .*?(;tag=[^\r\n]*)',ok).group(1)
    sip.sendto(req("ACK",1,to=to),('127.0.0.1',5096))
    sip.settimeout(6); t0=time.time()
    m=rd(); print(m.split('\r\n')[0], round(time.time()-t0,1),'s')
finally:
    p.terminate()
