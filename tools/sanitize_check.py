#!/usr/bin/env python3
"""Flags values in SIP text files that may be customer data.

It prints only file, line number and the KIND of finding, never the value.
Allowed: documentation IP ranges (RFC 5737, RFC 3849), example.com/net/org,
loopback. It is an aid, not a guarantee: a person must still read the files.

usage: sanitize_check.py FILE_OR_DIR ...      exit 1 if anything is flagged
"""
import ipaddress
import os
import re
import sys

DOC_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32",
    "2001:db8::/32", "::1/128", "::/128")]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Fa-f:])")
EMAIL_HOST = re.compile(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
OKHOST = re.compile(r"(^|\.)(example\.(com|net|org)|invalid|test|localhost)$", re.I)
# digit runs of 7+ (phone numbers), allowing - and spaces inside, but not hex-looking tokens
PHONE = re.compile(r"(?<![\w.])\+?\d[\d -]{6,}\d(?![\w])")
HOSTNAME = re.compile(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
SAFE_PHONE_CTX = re.compile(r"^(Content-Length|CSeq|Max-Forwards|Expires|o=|t=|a=|m=|Session-Expires|Min-SE)", re.I)


def in_doc(addr):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return True
    return any(a in n for n in DOC_NETS if n.version == a.version)


def check_line(line):
    kinds = set()
    for m in IPV4.finditer(line):
        if not in_doc(m.group(1)):
            kinds.add("ipv4-not-documentation")
    for m in IPV6.finditer(line):
        t = m.group(1)
        if t.count(":") >= 2 and not in_doc(t):
            kinds.add("ipv6-not-documentation")
    for m in EMAIL_HOST.finditer(line):
        if not OKHOST.search(m.group(1)) and not IPV4.fullmatch(m.group(1)):
            kinds.add("host-not-example")
    if not SAFE_PHONE_CTX.match(line):
        for m in PHONE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) >= 7:
                kinds.add("long-digit-run(phone?)")
    return kinds


def files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    yield os.path.join(root, n)
        else:
            yield p


def main(argv):
    bad = 0
    for f in files(argv[1:]):
        try:
            text = open(f, "rb").read().decode("latin-1")
        except OSError as e:
            print(f"{f}: cannot read ({e.__class__.__name__})")
            bad += 1
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for k in sorted(check_line(line)):
                print(f"{f}:{i}: {k}")
                bad += 1
    print(f"flagged: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
