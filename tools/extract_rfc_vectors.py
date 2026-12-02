#!/usr/bin/env python3
"""Extract the test messages of RFC 4475 and RFC 5118 into testdata files.

usage: extract_rfc_vectors.py rfc4475.txt rfc5118.txt OUTDIR
Writes OUTDIR/<rfc>/<name>.sip (CRLF line ends) and OUTDIR/<rfc>/INDEX.
Handles <hex>, <repeat count=N>, <allOneLine> and page breaks of the RFC text.
"""
import os, re, sys

FOOT = re.compile(r'^(Sparks|Gurbani), et al\.\s+Informational\s+\[Page \d+\]')
HEAD = re.compile(r'^RFC \d+\s{3,}.*\d{4}$')

def clean_lines(text):
    out = []
    for ln in text.replace('\r', '').split('\n'):
        out.append(ln.rstrip('\f') if ln.startswith('\f') else ln)
    return out

def render(s):
    # innermost-first expansion of <hex> and <repeat>
    # a <hex> element may span several lines of the RFC text: whitespace inside it is layout
    s = re.sub(r'<hex>([0-9A-Fa-f\s]*)</hex>', lambda m: bytes.fromhex(re.sub(r'\s+', '', m.group(1))).decode('latin-1'), s)
    while True:
        n = re.sub(r'<repeat count=(\d+)>((?:(?!<repeat).)*?)</repeat>', lambda m: m.group(2) * int(m.group(1)), s)
        if n == s:
            return s
        s = n

def messages(lines, indent):
    pad = ' ' * indent
    i, n = 0, len(lines)
    while i < n:
        m = re.match(r'^\s*Message Details\s*:\s*(\S+)', lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        i += 1
        body, pending, started = [], [], False
        while i < n:
            ln = lines[i]
            if FOOT.match(ln) or HEAD.match(ln.lstrip('\f')):
                pending = []          # blanks before a page break are noise
                i += 1
                continue
            if ln.strip() == '':
                pending.append('')
                i += 1
                continue
            if ln.startswith(pad) and not ln.startswith(pad + ' ' * 0 + '') is False:
                pass
            if ln.startswith(pad):
                if started:
                    body.extend(pending)
                pending = []
                started = True
                body.append(ln[indent:])
                i += 1
                continue
            break                      # prose or heading: message is over
        yield name, body

def assemble(body):
    out, buf = [], None
    for ln in body:
        if ln.strip() == '<allOneLine>':
            buf = ''
            continue
        if ln.strip() == '</allOneLine>':
            out.append(buf)
            buf = None
            continue
        if buf is not None:
            buf += ln
        else:
            out.append(ln)
    data = render('\r\n'.join(out)) + '\r\n'
    if '\r\n\r\n' not in data:      # header-only message: the RFC drops the closing blank line
        data += '\r\n'
    return data

def main(a, b, outdir):
    for src, tag, indent in ((a, 'rfc4475', 6), (b, 'rfc5118', 6)):
        text = open(src, encoding='utf-8', errors='replace').read()
        d = os.path.join(outdir, tag)
        os.makedirs(d, exist_ok=True)
        names = []
        for name, body in messages(clean_lines(text), indent):
            while body and body[-1] == '':
                body.pop()
            data = assemble(body)
            open(os.path.join(d, name + '.sip'), 'wb').write(data.encode('latin-1', errors='replace'))
            names.append(name)
        open(os.path.join(d, 'INDEX'), 'w').write('\n'.join(names) + '\n')
        print(tag, len(names))

if __name__ == '__main__':
    main(*sys.argv[1:4])
