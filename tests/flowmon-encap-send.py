#!/usr/bin/env python3
"""Test helper for tests/test-flowmon.sh: sends encapsulated TCP segments.

  flowmon-encap-send.py list
      print each case: NAME INNER_SRC INNER_SPORT EXPECTED_ENCAP (- for none)
  flowmon-encap-send.py send [NAME ...]
      send one frame of each case (all cases without names) on lo through a
      packet socket, so it passes TC egress and then ingress

Every case carries an inner IPv4/TCP segment from 10.77.<n>.1:<4000+n> to
10.77.0.254:80 with 100 bytes of payload, inside the case's layers, so the
test can find its flow by source address and port.
"""
import socket, struct, sys

def csum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ip4(src, dst, proto, payload, frag=0, tos=0):
    h = struct.pack('!BBHHHBBH4s4s', 0x45, tos, 20 + len(payload), 1, frag, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack('!H', csum(h)) + h[12:] + payload

def ip6(nh, payload):
    src = socket.inet_pton(socket.AF_INET6, 'fd00::1')
    dst = socket.inet_pton(socket.AF_INET6, 'fd00::2')
    return struct.pack('!IHBB', 0x60000000, len(payload), nh, 64) + src + dst + payload

def icmp(src, dst, typ, ident, seq=1, tos=0):
    m = struct.pack('!BBHHH', typ, 0, 0, ident, seq) + b'p' * 16
    m = m[:2] + struct.pack('!H', csum(m)) + m[4:]
    return ip4(src, dst, 1, m, tos=tos)

def tcp_seg(src, sport, dst, dport, seq, n, tos=0):
    pay = b'x' * n
    t = struct.pack('!HHIIBBHHH', sport, dport, seq, 1, 5 << 4, 0x18, 65535, 0, 0)
    ph = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(t) + n)
    t = t[:16] + struct.pack('!H', csum(ph + t + pay)) + t[18:]
    return ip4(src, dst, 6, t + pay, tos=tos)

def udp(sport, dport, payload):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload

def eth(etype, payload, dst=b'\0' * 6, src=b'\x02\0\0\0\0\x01'):
    return dst + src + struct.pack('!H', etype) + payload

def tag(tpid_inner_etype, vid, payload):        # VLAN tag body: TCI, inner EtherType
    return struct.pack('!HH', vid, tpid_inner_etype) + payload

def mpls(labels, payload):
    out = b''
    for i, l in enumerate(labels):
        out += struct.pack('!I', (l << 12) | ((1 if i == len(labels) - 1 else 0) << 8) | 64)
    return out + payload

def gre(proto, payload, csum_=False, key=None, seq=None):
    flags = (0x8000 if csum_ else 0) | (0x2000 if key is not None else 0) | (0x1000 if seq is not None else 0)
    h = struct.pack('!HH', flags, proto)
    if csum_:
        h += b'\0\0\0\0'
    if key is not None:
        h += struct.pack('!I', key)
    if seq is not None:
        h += struct.pack('!I', seq)
    return h + payload

def pppoe(ppp_payload, credit=False, sid=0x1234):
    body = (struct.pack('!HHH', 0x0106, 4, 100) + struct.pack('!H', 200) if credit else b'') + ppp_payload
    return struct.pack('!BBHH', 0x11, 0, sid, len(body)) + body

OUT1, OUT2 = '192.0.2.1', '192.0.2.2'

def cases():
    c = []
    def add(name, enc, build):
        n = len(c) + 1
        src, sport = '10.77.%d.1' % n, 4000 + n
        inner = tcp_seg(src, sport, '10.77.0.254', 80, 1000, 100)
        c.append((name, src, sport, enc, build(inner)))
    E = lambda p: eth(0x0800, p)
    add('plain', '-', lambda i: E(i))
    add('vlan', 'vlan', lambda i: eth(0x8100, tag(0x0800, 100, i)))
    add('qinq', 'vlan/vlan', lambda i: eth(0x88a8, tag(0x8100, 200, tag(0x0800, 100, i))))
    add('pppoe', 'pppoe', lambda i: eth(0x8864, pppoe(b'\x00\x21' + i)))
    add('pppoe-credit', 'pppoe', lambda i: eth(0x8864, pppoe(b'\x00\x21' + i, credit=True)))
    add('pppoe-pfc', 'pppoe', lambda i: eth(0x8864, pppoe(b'\x21' + i)))
    add('vlan-pppoe-credit', 'vlan/pppoe', lambda i: eth(0x8100, tag(0x8864, 100, pppoe(b'\x00\x21' + i, credit=True))))
    add('mpls', 'mpls', lambda i: eth(0x8847, mpls([100, 200], i)))
    add('mpls-pw-cw', 'mpls/pw', lambda i: eth(0x8847, mpls([100, 200], b'\0\0\0\0' + E(i))))
    add('mpls-pw-nocw', 'mpls/pw', lambda i: eth(0x8847, mpls([300], eth(0x0800, i, dst=b'\x52\x54\0\0\0\x09'))))
    add('gre', 'gre', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x0800, i))))
    add('gre-ckey-seq', 'gre', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x0800, i, csum_=True, key=7, seq=9))))
    add('gretap', 'gre/eth', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x6558, E(i), key=5))))
    add('gretap-vlan', 'gre/eth/vlan', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x6558, eth(0x8100, tag(0x0800, 10, i))))))
    # PPTP: enhanced GRE v1 (K, S, A), PPP with address and control
    add('pptp', 'gre/ppp', lambda i: E(ip4(OUT1, OUT2, 47, struct.pack('!HHHHII', 0x3081, 0x880b, len(i) + 4, 1, 5, 4) + b'\xff\x03\x00\x21' + i)))
    add('pppoe-gre', 'pppoe/gre', lambda i: eth(0x8864, pppoe(b'\x00\x21' + ip4(OUT1, OUT2, 47, gre(0x0800, i)))))
    add('mpls-over-gre', 'gre/mpls', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x8847, mpls([16], i)))))
    add('vxlan', 'vxlan', lambda i: E(ip4(OUT1, OUT2, 17, udp(54321, 4789, struct.pack('!II', 0x08000000, 42 << 8) + E(i)))))
    add('vxlan-8472', 'vxlan', lambda i: E(ip4(OUT1, OUT2, 17, udp(54322, 8472, struct.pack('!II', 0x08000000, 43 << 8) + E(i)))))
    add('geneve-opts', 'geneve', lambda i: E(ip4(OUT1, OUT2, 17, udp(54323, 6081, struct.pack('!BBHI', 2, 0, 0x6558, 7 << 8) + b'\x01\x02\x03\x01' + b'abcd' + E(i)))))
    add('ipip', 'ipip', lambda i: E(ip4(OUT1, OUT2, 4, i)))
    add('ip6tnl', 'ip6tnl', lambda i: eth(0x86dd, ip6(4, i)))
    add('gre-over-ip6', 'gre', lambda i: eth(0x86dd, ip6(47, gre(0x0800, i))))
    add('sit-gre', 'sit/gre', lambda i: E(ip4(OUT1, OUT2, 41, ip6(47, gre(0x0800, i)))))
    # L2TPv2 data with length and sequence numbers, PPP with FF 03
    add('l2tp', 'l2tp', lambda i: E(ip4(OUT1, OUT2, 17, udp(1701, 1701, struct.pack('!HHHHHH', 0x4802, 0, 5, 6, 0, 0) + b'\xff\x03\x00\x21' + i))))
    # GTP-U with S and one extension header (PDU session container, 1 word)
    add('gtpu-ext', 'gtpu', lambda i: E(ip4(OUT1, OUT2, 17, udp(2152, 2152, struct.pack('!BBHI', 0x36, 0xff, len(i) + 8, 0x1001) + struct.pack('!HBB', 1, 0, 0x85) + b'\x01\x00\x09\x00' + i))))
    add('mpls-in-udp', 'udp/mpls', lambda i: E(ip4(OUT1, OUT2, 17, udp(49152, 6635, mpls([77], i)))))
    add('gre-in-udp', 'udp/gre', lambda i: E(ip4(OUT1, OUT2, 17, udp(49153, 4754, gre(0x0800, i)))))
    add('erspan2', 'gre/erspan', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x88be, struct.pack('!II', 0x10010000, 0) + E(i), seq=1))))
    add('erspan3', 'gre/erspan', lambda i: E(ip4(OUT1, OUT2, 47, gre(0x22eb, struct.pack('!III', 0x20010000, 0, 0) + E(i), seq=1))))
    add('vlan-pppoe-gre-mpls', 'vlan/pppoe/gre/mpls', lambda i: eth(0x8100, tag(0x8864, 7, pppoe(b'\x00\x21' + ip4(OUT1, OUT2, 47, gre(0x8847, mpls([1000, 2000], i)))))))
    return c

def main(a):
    cs = cases()
    if a[:1] == ['list']:
        for name, src, sport, enc, _ in cs:
            print(name, src, sport, enc)
        return
    if a[:1] != ['send']:
        sys.exit(__doc__)
    want = set(a[1:])
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(('lo', 0))
    for name, _, _, _, frame in cs:
        if not want or name in want:
            s.send(frame)

main(sys.argv[1:])
