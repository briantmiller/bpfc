#!/usr/bin/env python3
"""Test helper for tests/test-flowmon.sh: DNS queries and responses for
flowmon-dns (20.bpfc), sent through a packet socket on lo.

  flowmon-dns-send.py dns      the queries and responses below
  flowmon-dns-send.py late     a newer answer for 10.81.0.1 (most recent wins)
  flowmon-dns-send.py flows    one TCP segment from 10.80.0.1 to each address

Answers (client 10.80.0.1, server 10.80.0.53):
  10.81.0.1  www.example.com                                    UDP
  10.81.0.2, 10.81.0.3  www.cdn-test.org -> CNAME e1.cdnnet.net UDP
  10.81.0.6  img.cdn-test.org -> CNAME e2.cdn-test.org (compressed target)
  10.81.0.4  tcp.example.net                                    TCP
  10.81.0.5  gre.example.com                                    inside GRE
  10.81.0.9  nobody.example.com: a response without its query (not stored)
  10.81.0.7  a 150-byte name (stored cut at 128 bytes)
"""
import importlib.util, io, contextlib, os, socket, struct, sys

spec = importlib.util.spec_from_file_location('es', os.path.join(os.path.dirname(__file__), 'flowmon-encap-send.py'))
es = importlib.util.module_from_spec(spec)
_argv = sys.argv; sys.argv = ['x', 'list']
with contextlib.redirect_stdout(io.StringIO()):
    spec.loader.exec_module(es)
sys.argv = _argv

CLI, SRV = '10.80.0.1', '10.80.0.53'

def qname(n):
    return b''.join(bytes([len(l)]) + l.encode() for l in n.split('.')) + b'\0'

def query(txid, name):
    return struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack('!HH', 1, 1)

def response(txid, name, answers):
    """answers: list of (owner bytes, type, rdata bytes)."""
    m = struct.pack('!HHHHHH', txid, 0x8180, 1, len(answers), 0, 0) + qname(name) + struct.pack('!HH', 1, 1)
    for owner, t, rd in answers:
        m += owner + struct.pack('!HHIH', t, 1, 300, len(rd)) + rd
    return m

PTR_Q = b'\xc0\x0c'                       # the question name
A = lambda ip: socket.inet_aton(ip)

def udp_frame(src, sport, dst, dport, payload, gre=False):
    ip = es.ip4(src, dst, 17, es.udp(sport, dport, payload))
    if gre:
        ip = es.ip4('192.0.2.1', '192.0.2.2', 47, es.gre(0x0800, ip))
    return es.eth(0x0800, ip)

def tcp_frame(src, sport, dst, dport, payload):
    t = struct.pack('!HHIIBBHHH', sport, dport, 1, 1, 5 << 4, 0x18, 65535, 0, 0) + payload
    return es.eth(0x0800, es.ip4(src, dst, 6, t))

def frames(which):
    out = []
    if which == 'dns':
        q = lambda txid, port, name: out.append(udp_frame(CLI, port, SRV, 53, query(txid, name)))
        r = lambda txid, port, name, ans, **k: out.append(udp_frame(SRV, 53, CLI, port, response(txid, name, ans), **k))
        q(0x1111, 33001, 'www.example.com')
        r(0x1111, 33001, 'www.example.com', [(PTR_Q, 1, A('10.81.0.1'))])
        # CNAME with the whole target written out; the A records point at it
        m = response(0x2222, 'www.cdn-test.org', [])
        off = len(m)                                  # the CNAME record starts here
        cname = qname('e1.cdnnet.net')
        ans = [(PTR_Q, 5, cname)]
        tgt = struct.pack('!H', 0xc000 | (off + 2 + 10))   # its rdata
        ans += [(tgt, 1, A('10.81.0.2')), (tgt, 1, A('10.81.0.3'))]
        q(0x2222, 33002, 'www.cdn-test.org')
        r(0x2222, 33002, 'www.cdn-test.org', ans)
        # CNAME target "e2" + a pointer to "cdn-test.org" in the question
        m = response(0x3333, 'img.cdn-test.org', [])
        rd = b'\x02e2' + struct.pack('!H', 0xc000 | (12 + 4))
        tgt = struct.pack('!H', 0xc000 | (len(m) + 2 + 10))
        q(0x3333, 33003, 'img.cdn-test.org')
        r(0x3333, 33003, 'img.cdn-test.org', [(PTR_Q, 5, rd), (tgt, 1, A('10.81.0.6'))])
        # TCP: a 2-byte length in front of each message
        qm = query(0x4444, 'tcp.example.net'); rm = response(0x4444, 'tcp.example.net', [(PTR_Q, 1, A('10.81.0.4'))])
        out.append(tcp_frame(CLI, 33004, SRV, 53, struct.pack('!H', len(qm)) + qm))
        out.append(tcp_frame(SRV, 53, CLI, 33004, struct.pack('!H', len(rm)) + rm))
        # inside GRE
        out.append(udp_frame(CLI, 33005, SRV, 53, query(0x5555, 'gre.example.com'), gre=True))
        out.append(udp_frame(SRV, 53, CLI, 33005, response(0x5555, 'gre.example.com', [(PTR_Q, 1, A('10.81.0.5'))]), gre=True))
        # no query for this one
        r(0x6666, 33006, 'nobody.example.com', [(PTR_Q, 1, A('10.81.0.9'))])
        # a long name
        long = '.'.join(['l%02d' % i + 'x' * 25 for i in range(5)]) + '.example'
        q(0x7777, 33007, long)
        r(0x7777, 33007, long, [(PTR_Q, 1, A('10.81.0.7'))])
    elif which == 'late':
        out.append(udp_frame(CLI, 33008, SRV, 53, query(0x8888, 'new.example.com')))
        out.append(udp_frame(SRV, 53, CLI, 33008, response(0x8888, 'new.example.com', [(PTR_Q, 1, A('10.81.0.1'))])))
    elif which == 'flows':
        for i in (1, 2, 3, 4, 5, 6, 7, 9):
            out.append(es.eth(0x0800, es.tcp_seg(CLI, 40000 + i, '10.81.0.%d' % i, 443, 1000, 50)))
    else:
        sys.exit(__doc__)
    return out

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(('lo', 0))
for f in frames(sys.argv[1] if len(sys.argv) > 1 else ''):
    s.send(f)
