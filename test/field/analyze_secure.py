#!/usr/bin/env python3
"""LAB_SECURE=1 랩 캡처 판정 (M5 TLS-026, SRT-025).

Asterisk(PBX) <-> VBGW 구간에 평문 SIP 와 평문 RTP 가 없는지 본다.
  - 평문 SIP: PBX 와 vbgw(--sig-ip) 사이 UDP --sip-port 패킷 수 (0 이어야 한다)
  - TLS: PBX 와 vbgw 사이 TCP 5061/5091 의 TLS 레코드(첫 바이트 0x16 핸드셰이크, 0x17 데이터) 수 (> 0)
  - RTP: PBX 와 미디어(--media-ip) 사이 UDP 의 RTP 패킷. G.711 20 ms 는 평문이면 172바이트,
    SRTP(80비트 태그)면 182바이트, 32비트 태그면 176바이트다. 평문 172 는 0 이어야 한다.
SIP 내용은 볼 수 없으므로(암호화) 호 판정은 사람이 EVIDENCE.md 에 적는다.

  python3 -I analyze_secure.py --pcap capture.pcap --sig-ip A --media-ip M --pbx-ip P --sip-port 5090 --rtp-min 40000 --rtp-max 40099
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_evidence import ip_of, read_packets, udp_of  # noqa: E402


def tcp_of(ip):
    if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl = (ip[0] & 15) * 4
    total = struct.unpack("!H", ip[2:4])[0]
    t = ip[ihl:total]
    if len(t) < 20:
        return None
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    sp, dp = struct.unpack("!HH", t[:4])
    off = (t[12] >> 4) * 4
    return src, sp, dst, dp, t[off:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--sig-ip", required=True)
    ap.add_argument("--media-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--sip-port", type=int, default=5090)
    ap.add_argument("--rtp-min", type=int, required=True)
    ap.add_argument("--rtp-max", type=int, required=True)
    a = ap.parse_args()
    plain_sip = tls_hs = tls_data = 0
    sizes = {}
    for _, lt, pkt in read_packets(a.pcap):
        ip = ip_of(lt, pkt)
        u = udp_of(ip)
        if u:
            src, sp, dst, dp, data = u["src"], u["sport"], u["dst"], u["dport"], u["payload"]
            pair = {src, dst}
            if pair == {a.pbx_ip, a.sig_ip} and a.sip_port in (sp, dp):
                plain_sip += 1
            if pair == {a.pbx_ip, a.media_ip} and (a.rtp_min <= sp <= a.rtp_max or a.rtp_min <= dp <= a.rtp_max):
                if len(data) >= 12 and data[0] >> 6 == 2 and not (200 <= data[1] <= 204):
                    sizes[len(data)] = sizes.get(len(data), 0) + 1
            continue
        t = tcp_of(ip)
        if t:
            src, sp, dst, dp, data = t
            if {src, dst} == {a.pbx_ip, a.sig_ip} and data:
                if data[0] == 0x16:
                    tls_hs += 1
                elif data[0] == 0x17:
                    tls_data += 1
    plain_rtp = sizes.get(172, 0)
    srtp = sizes.get(182, 0) + sizes.get(176, 0)
    print("== LAB_SECURE 캡처 판정 (TLS-026, SRT-025) ==")
    print(f"평문 SIP (UDP {a.sip_port}, PBX <-> vbgw): {plain_sip}  -> {'PASS' if plain_sip == 0 else 'FAIL'}")
    print(f"TLS 레코드 (PBX <-> vbgw): 핸드셰이크 {tls_hs}, 데이터 {tls_data}  -> {'PASS' if tls_hs > 0 and tls_data > 0 else 'FAIL'}")
    print(f"RTP 크기 분포 (PBX <-> 미디어): {dict(sorted(sizes.items()))}")
    print(f"  평문 G.711 20 ms(172바이트): {plain_rtp}  -> {'PASS' if plain_rtp == 0 else 'FAIL'}")
    print(f"  SRTP(182 또는 176바이트): {srtp}  -> {'PASS' if srtp > 0 else 'FAIL (호가 없었거나 SRTP 가 아니다)'}")
    ok = plain_sip == 0 and tls_hs > 0 and tls_data > 0 and plain_rtp == 0 and srtp > 0
    print("전체:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
