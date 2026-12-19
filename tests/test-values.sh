#!/bin/bash
# What programs compute, not only that they compile: each check attaches a
# program to a veth, runs it once on a fixed frame with BPF_PROG_TEST_RUN
# (tests/prog-test-run.c) and looks at the values it stored in map VAL or the
# bytes it wrote. No traffic and no timing: it runs in a few seconds.
#
# Covers byte order and variable sizes (get/set/match with variables wider
# than the field), MAC variables as 48-bit numbers, MAC literals, constants of
# 32 bits and more in comparisons, match <port|mac> %VAR, set val slices and
# calc expressions.

cd "$(dirname "$0")/.." || exit 1
source tests/lib.sh
require_root values
require_cmds values ip cc

T=$(mktemp -d)
NS=bpfc-values
MAPS=/run/bpfc-values-maps     # its own bpffs: "ip netns exec" remounts /sys
cleanup() { ip netns del $NS 2>/dev/null; umount "$MAPS" 2>/dev/null; rm -rf "$T"; rmdir "$MAPS" 2>/dev/null; }
trap cleanup EXIT
cleanup; T=$(mktemp -d)

cc -O2 -Wall -o "$T/run" tests/prog-test-run.c || { test_fail "values: build prog-test-run"; tests_exit; }
# The veth stays down: BPF_PROG_TEST_RUN needs no link, and a link that is
# up brings the kernel's own IPv6 (router solicitations, MLD reports from
# vt1) to vt0, where the program ran on them and overwrote the results
# (ip6-src read fe80::..., arp-htype 0x6000), at random.
ip netns add $NS && ip -n $NS link add vt0 type veth peer name vt1 ||
	{ test_skip "values: no veth in a namespace"; tests_exit; }
mkdir -p "$MAPS" && mount -t bpf bpf "$MAPS" || { test_fail "values: mount bpffs on $MAPS"; tests_exit; }

# Ethernet 02:11:22:33:44:55 <- 02:66:77:88:99:aa, IPv4 10.1.2.3 -> 10.4.5.6,
# TCP 0x1122 -> 0x3344 (seq 0x81020304), 8 bytes of payload
TCP4=0211223344550266778899aa080045b900301234000021066bce0a0102030a040506112233448102030485060708501243213fd000007061796c6f616421
# the same addresses, UDP 0x1122 -> 0x3344
UDP4=0211223344550266778899aa080045b900240001000021117e020a0102030a040506112233440010e3097061796c6f616421
# IPv6 2001:db8::1 -> 2001:db8::2, UDP
IP6=ffffffffffff00000000000086dd6b8123450010114020010db800000000000000000000000120010db80000000000000000000000021122334400107e117878787878787878

OUT=
# run PROGRAM FRAME: attach, run once, OUT = the frame afterwards; 1 if it did not compile
run() {
	rm -rf "$MAPS"/*
	local info id
	info=$(ip netns exec $NS ./bpfc -m "$MAPS" -i vt0 -p 5 -I "$1" 2>&1) || { echo "    $1"; echo "$info" | head -3 | sed 's/^/    /'; return 1; }
	id=$(sed -n 's/.*BPFC_INFO id=\([0-9]*\).*/\1/p' <<< "$info")
	OUT=$("$T/run" "$id" "$2" | sed -n 2p)
}
# mapval KEY: map VAL's value at KEY in hex, empty when there is none
mapval() {
	./bpfc -m "$MAPS" -r VAL 2>/dev/null | awk -v k=$(($1)) '/Key:/ { if (strtonum($3) == k) print $6 }'
}
# val NAME PROGRAM FRAME KEY EXPECTED (a number, or "none")
val() {
	local got
	run "$2" "$3" || { test_fail "$1 (compile)"; return; }
	got=$(mapval "$4")
	if [ "$5" = none ]; then [ -z "$got" ] && test_pass "$1" || test_fail "$1 (got $got, want none)"
	elif [ -n "$got" ] && [ $((got)) -eq $(($5)) ]; then test_pass "$1"
	else test_fail "$1 (got ${got:-none}, want $5)"; fi
}
# bytes NAME PROGRAM FRAME OFFSET HEX: the frame afterwards has HEX at OFFSET
bytes() {
	run "$2" "$3" || { test_fail "$1 (compile)"; return; }
	local got=${OUT:$(($4 * 2)):${#5}}
	[ "$got" = "$5" ] && test_pass "$1" || test_fail "$1 (got $got, want $5)"
}

echo "byte order and variable sizes"
val VAL-get-ip-src        'get ip-src A; set map VAL 0 %A' $TCP4 0 0x0a010203
val VAL-get-port-4        'decl P 4; get tcp-src P; set map VAL 0 %P' $TCP4 0 0x1122
val VAL-get-port-8        'decl P 8; get tcp-dst P; set map VAL 0 %P' $TCP4 0 0x3344
val VAL-get-ip-8          'decl A 8; get ip-dst A; set map VAL 0 %A' $TCP4 0 0x0a040506
val VAL-get-tos-4         'decl T 4; get ip-tos T; set map VAL 0 %T' $TCP4 0 0xb9
val VAL-get-bytes         'get bytes 26 4 A; set map VAL 0 %A' $TCP4 0 0x0a010203
bytes VAL-set-ethproto-4  'decl E 4; set val E 0x86dd; set eth-proto %E' $TCP4 12 86dd
bytes VAL-set-port-8      'decl P 8; set val P 0x5566; set tcp-dst %P' $TCP4 36 5566
bytes VAL-set-bytes-var   'get ip-src A; set bytes 30 4 %A' $TCP4 30 0a010203
bytes VAL-roundtrip-4     'decl P 4; get tcp-src P; set tcp-dst %P' $TCP4 36 1122

echo "match <field> %VAR agrees with get"
val VAL-match-tcp-dst     'decl P 4; set val P 0x3344; match tcp-dst %P; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-match-tcp-dst-no  'decl P 4; set val P 0x3345; match tcp-dst %P; set map VAL 0 1; end-match' $TCP4 0 none
val VAL-match-tcp-src-get 'get tcp-src P; match tcp-src %P; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-match-udp-src     'decl P 2; set val P 0x1122; match udp-src %P; set map VAL 0 1; end-match' $UDP4 0 1
val VAL-match-udp-dst-get 'get udp-dst P; match udp-dst %P; set map VAL 0 1; end-match' $UDP4 0 1

echo "MAC variables are 48-bit numbers"
val VAL-mac-src           'get src-mac M; set map VAL 0 %M' $TCP4 0 0x0266778899aa
val VAL-mac-dst           'get dst-mac M; set map VAL 0 %M' $TCP4 0 0x021122334455
val VAL-mac-is-pack       'get src-mac M; pack K src-mac; if M eq %K; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-mac-is-bytes      'get bytes 6 8 X; calc rsh X 16; get src-mac M; if M eq %X; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-mac-if-literal    'get src-mac M; if M eq 02:66:77:88:99:aa; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-mac-group-bit     'get dst-mac M; calc rsh M 40; calc and M 1; set map VAL 0 %M' $TCP4 0 0
val VAL-mac-match-var     'decl M 6; set val M 02:66:77:88:99:aa; match src-mac %M; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-mac-match-var-no  'decl M 6; set val M 02:66:77:88:99:ab; match src-mac %M; set map VAL 0 1; end-match' $TCP4 0 none
val VAL-mac-match-get     'get dst-mac M; match dst-mac %M; set map VAL 0 1; end-match' $TCP4 0 1
bytes VAL-mac-swap        'get dst-mac D; get src-mac S; set dst-mac %S; set src-mac %D' $TCP4 0 0266778899aa021122334455
bytes VAL-mac-set-literal 'decl M 6; set val M 02:aa:bb:cc:dd:ee; set dst-mac %M' $TCP4 0 02aabbccddee
bytes VAL-mac-decl-8      'decl M 8; get src-mac M; set dst-mac %M' $TCP4 0 0266778899aa

echo "constants of 32 bits and more"
val VAL-if-wide           'decl V 8; set val V 0x123456789; if V eq 0x123456789; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-if-high-bit       'decl V 8; set val V 0x80000000; if V eq 0x80000000; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-if-gt-high-bit    'decl V 8; set val V 0x80000000; if V gt 0x7fffffff; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-if-minus-one      'decl V 8; set val V -1; if V eq -1; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-if-seq-4          'get tcp-seq S; if S eq 0x81020304; set map VAL 0 1; end-if' $TCP4 0 1

echo "set val slices"
val VAL-slice-0           'get ip-src A; decl B 4; set val B %A[0]; set map VAL 0 %B' $TCP4 0 0x0a
val VAL-slice-mid         'get ip-src A; decl B 4; set val B %A[1:3]; set map VAL 0 %B' $TCP4 0 0x0102
val VAL-slice-last        'get ip-src A; decl B 4; set val B %A[-1]; set map VAL 0 %B' $TCP4 0 0x03
val VAL-slice-tail        'get ip-src A; decl B 4; set val B %A[-2:]; set map VAL 0 %B' $TCP4 0 0x0203
val VAL-slice-head        'get ip-src A; decl B 4; set val B %A[:2]; set map VAL 0 %B' $TCP4 0 0x0a01
val VAL-slice-declared    'decl P 8; get tcp-dst P; decl B 4; set val B %P[0:2]; set map VAL 0 %B' $TCP4 0 0
val VAL-slice-low         'decl P 8; get tcp-dst P; decl B 4; set val B %P[-2:]; set map VAL 0 %B' $TCP4 0 0x3344
val VAL-slice-write       'get ip-src A; set val A[1:2] 0xff; set map VAL 0 %A' $TCP4 0 0x0aff0203
val VAL-slice-both        'get ip-src A; get ip-dst D; set val A[1:2] %D[3:4]; set map VAL 0 %A' $TCP4 0 0x0a060203
val VAL-slice-same-left   'get ip-src A; set val A[0:2] %A[1:3]; set map VAL 0 %A' $TCP4 0 0x01020203
val VAL-slice-same-right  'get ip-src A; set val A[1:3] %A[0:2]; set map VAL 0 %A' $TCP4 0 0x0a0a0103
val VAL-slice-whole-src   'get ip-src A; decl B 1; set val B 0x77; set val A[2:4] %B; set map VAL 0 %A' $TCP4 0 0x0a010077
val VAL-slice-8-write     'decl W 8; set val W 0x1122334455667788; set val W[2:6] 0xdeadbeef; set map VAL 0 %W' $TCP4 0 0x1122deadbeef7788
val VAL-slice-8-read      'decl W 8; set val W 0x1122334455667788; decl X 8; set val X %W[1:8]; set map VAL 0 %X' $TCP4 0 0x22334455667788
val VAL-slice-mac-oui     'get src-mac M; decl O 4; set val O %M[0:3]; set map VAL 0 %O' $TCP4 0 0x026677
val VAL-slice-mac-nic     'get src-mac M; decl O 4; set val O %M[-3:]; set map VAL 0 %O' $TCP4 0 0x8899aa
val VAL-slice-mac-write   'get src-mac M; set val M[0:3] 0x00005e; set map VAL 0 %M' $TCP4 0 0x00005e8899aa
val VAL-slice-ip6-prefix  'get ip6-src S; decl P 8; set val P %S[0:8]; set map VAL 0 %P' $IP6 0 0x20010db800000000
val VAL-slice-ip6-iid     'get ip6-src S; decl P 8; set val P %S[-8:]; set map VAL 0 %P' $IP6 0 1
val VAL-slice-ip6-copy    'get ip6-src S; get ip6-dst D; set val S[8:16] %D[8:16]; decl Q 8; set val Q %S[-8:]; set map VAL 0 %Q' $IP6 0 2
val VAL-slice-ip6-move    'get ip6-src S; set val S[2:14] %S[0:12]; decl Q 8; set val Q %S[0:8]; set map VAL 0 %Q' $IP6 0 0x200120010db80000
bytes VAL-slice-ip6-set   'get ip6-src S; set val S[-2:] 0xabcd; set ip6-dst %S' $IP6 38 20010db800000000000000000000abcd

echo "IPv6 variables"
val VAL-ip6-neighbor-kept 'decl W 4; set val W 7; decl S 16; get ip6-src S; set map VAL 0 %W' $IP6 0 7
bytes VAL-ip6-copy        'get ip6-src S; set ip6-dst %S' $IP6 38 20010db8000000000000000000000001

echo "mixed sizes compare the actual numbers"
# every pair of sizes, both orders: equal values match, and a value only the
# wider side can hold never equals the narrower one
for a in 1 2 4 8; do for b in 1 2 4 8; do
	val VAL-mix-eq-$a-$b "decl A $a; decl B $b; set val A 5; set val B 5; if A eq %B; set map VAL 0 1; end-if" $TCP4 0 1
	w=$a; [ $b -gt $w ] && w=$b
	[ $a -eq $b ] && continue
	big=$(( w == 8 ? 0x100000005 : w == 4 ? 0x10005 : 0x105 ))
	if [ $b -gt $a ]; then
		val VAL-mix-ne-$a-$b "decl A $a; decl B $b; set val A 5; set val B $big; if A eq %B; set map VAL 0 1; end-if" $TCP4 0 none
		val VAL-mix-lt-$a-$b "decl A $a; decl B $b; set val A 5; set val B $big; if A lt %B; set map VAL 0 1; end-if" $TCP4 0 1
	else
		val VAL-mix-ne-$a-$b "decl A $a; decl B $b; set val A $big; set val B 5; if A eq %B; set map VAL 0 1; end-if" $TCP4 0 none
		val VAL-mix-gt-$a-$b "decl A $a; decl B $b; set val A $big; set val B 5; if A gt %B; set map VAL 0 1; end-if" $TCP4 0 1
	fi
done; done
val VAL-field-wide-var    'decl V 8; set val V 0x13344; match tcp-dst %V; set map VAL 0 1; end-match' $TCP4 0 none
val VAL-field-wide-equal  'decl V 8; set val V 0x3344; match tcp-dst %V; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-field-narrow-var  'decl V 1; set val V 6; match ip-proto %V; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-field-1-byte-port 'decl V 1; set val V 0x44; match tcp-dst %V; set map VAL 0 1; end-match' $TCP4 0 none

echo "slices in if, match val and match <field>"
val VAL-cmp-ip6-both      'get ip6-src S; match S[0:8] eq 0x20010db800000000; match S[8:] eq 1; set map VAL 0 1; end-match; end-match' $IP6 0 1
val VAL-cmp-ip6-lo-no     'get ip6-src S; match S[0:8] eq 0x20010db800000000; match S[8:] eq 2; set map VAL 0 1; end-match; end-match' $IP6 0 none
val VAL-cmp-ip6-hi-no     'get ip6-src S; match S[0:8] eq 0x20010db800000001; match S[8:] eq 1; set map VAL 0 1; end-match; end-match' $IP6 0 none
val VAL-cmp-ip6-const     'const HI 0x20010db800000000; get ip6-src S; if S[0:8] eq $HI; set map VAL 0 1; end-if' $IP6 0 1
val VAL-cmp-ip6-two-vars  'get ip6-src S; get ip6-dst D; if S[0:8] eq %D[0:8]; set map VAL 0 1; end-if' $IP6 0 1
val VAL-cmp-ip6-lt        'get ip6-src S; get ip6-dst D; if S[-1] lt %D[-1]; set map VAL 0 1; end-if' $IP6 0 1
val VAL-cmp-ip6-ne        'get ip6-src S; if S[0:2] ne 0x2001; set map VAL 0 1; end-if' $IP6 0 none
val VAL-cmp-match-val     'get ip6-src S; match val %S[-8:] eq 1; set map VAL 0 1; end-match' $IP6 0 1
val VAL-cmp-ip4-byte      'get ip-src A; if A[0] eq 10; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-cmp-ip4-bytes     'get ip-src A; if A[1:3] eq 0x0102; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-cmp-slice-slice   'get ip-src A; get ip-dst D; if A[3] lt %D[3]; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-cmp-var-slice     'get ip-src A; decl B 4; set val B 0x0102; if B eq %A[1:3]; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-cmp-mac-oui       'get src-mac M; if M[0:3] eq 0x026677; set map VAL 0 1; end-if' $TCP4 0 1
val VAL-cmp-field-slice   'decl P 8; set val P 0x99993344; match tcp-dst %P[-2:]; set map VAL 0 1; end-match' $TCP4 0 1
val VAL-cmp-field-whole   'decl P 8; set val P 0x99993344; match tcp-dst %P; set map VAL 0 1; end-match' $TCP4 0 none
val VAL-cmp-seq           'get tcp-seq S; decl T 8; set val T %S; calc add T 5; if S[0:4] seq-lt %T; set map VAL 0 1; end-if' $TCP4 0 1

echo "comparison operators as symbols"
val VAL-op-ip6-two-step   'const HI 0x20010db800000000; const LO 1; get ip6-src S; match S[0:8] == $HI; match S[8:] == $LO; set map VAL 0 1; end-match; end-match' $IP6 0 1
val VAL-op-ne             'get ip-src A; if A != 0x0a010203; set map VAL 0 1; end-if' $TCP4 0 none
val VAL-op-lt-gt          'get tcp-dst P; if P > 0x3343; if P < 0x3345; set map VAL 0 1; end-if; end-if' $TCP4 0 1
val VAL-op-le-ge          'get tcp-dst P; if P >= 0x3344; if P <= 0x3344; set map VAL 0 1; end-if; end-if' $TCP4 0 1

echo "calc <VAR> = <expression>"
V2='decl A 8; decl B 8; decl C 8; decl X 8'
val VAL-calc-example      'decl X 4; decl Y 4; set val X 7; set val Y 5; calc X = 10 * (X + Y)/2; set map VAL 0 %X' $TCP4 0 60
val VAL-calc-prec-mul     "$V2; set val A 2; set val B 3; set val C 4; calc X = A + B * C; set map VAL 0 %X" $TCP4 0 14
val VAL-calc-parens       "$V2; set val A 2; set val B 3; set val C 4; calc X = (A + B) * C; set map VAL 0 %X" $TCP4 0 20
val VAL-calc-prec-shift   "$V2; set val A 2; set val B 3; set val C 4; calc X = A + B << C; set map VAL 0 %X" $TCP4 0 80
val VAL-calc-prec-bits    "$V2; set val A 6; set val B 3; set val C 8; calc X = B & C ^ A | 1; set map VAL 0 %X" $TCP4 0 7
val VAL-calc-left-assoc   "$V2; set val A 20; set val B 3; set val C 4; calc X = A - B - C; set map VAL 0 %X" $TCP4 0 13
val VAL-calc-left-div     "$V2; set val A 5; set val B 2; calc X = 100 / A / B; set map VAL 0 %X" $TCP4 0 10
val VAL-calc-const-left   "$V2; set val A 5; calc X = 17 % A; set map VAL 0 %X" $TCP4 0 2
val VAL-calc-mod-sigil    "$V2; set val A 17; set val B 5; calc X = %A%%B; set map VAL 0 %X" $TCP4 0 2
val VAL-calc-no-spaces    "$V2; set val A 2; set val B 3; calc X=(A+B)*2; set map VAL 0 %X" $TCP4 0 10
val VAL-calc-not-1byte    'decl A 1; decl X 1; set val A 0x0f; calc X = ~A; set map VAL 0 %X' $TCP4 0 0xf0
val VAL-calc-neg-2byte    'decl A 2; decl X 2; set val A 1; calc X = -A; set map VAL 0 %X' $TCP4 0 0xffff
val VAL-calc-unsigned-div "$V2; set val A -1; calc X = A / 2; set map VAL 0 %X" $TCP4 0 0x7fffffffffffffff
val VAL-calc-logical-rsh  "$V2; set val A -1; calc X = A >> 60; set map VAL 0 %X" $TCP4 0 15
val VAL-calc-div-zero-var "$V2; set val A 7; set val B 0; calc X = A / B; set map VAL 0 %X" $TCP4 0 0
val VAL-calc-mod-zero-var "$V2; set val A 7; set val B 0; calc X = A % B; set map VAL 0 %X" $TCP4 0 7
val VAL-calc-shift-var    "$V2; set val A 1; set val B 40; calc X = A << B; set map VAL 0 %X" $TCP4 0 0x10000000000
val VAL-calc-compare      "$V2; set val A 7; set val B 5; calc X = (A > B) + (A == 7) * 2 + (A != B && B < 10) * 4 + (A <= B) * 8; set map VAL 0 %X" $TCP4 0 7
val VAL-calc-logical-not  "$V2; set val A 0; set val B 3; calc X = !A + !B + (A || B) * 2; set map VAL 0 %X" $TCP4 0 3
val VAL-calc-ternary      "$V2; set val A 3; set val B 10; calc X = A > B ? A - B : B - A; set map VAL 0 %X" $TCP4 0 7
val VAL-calc-ternary-nest "$V2; set val A 3; calc X = A == 1 ? 10 : A == 3 ? 30 : 99; set map VAL 0 %X" $TCP4 0 30
val VAL-calc-wide-const   "$V2; set val A 1; calc X = A + 0x123456789; set map VAL 0 %X" $TCP4 0 0x12345678a
val VAL-calc-const        "const K 3; $V2; set val A 2; calc X = A * \$K + \$((1 << 4)); set map VAL 0 %X" $TCP4 0 22
val VAL-calc-field        'get ip-len L; decl X 4; calc X = (L - 20) * 8; set map VAL 0 %X' $TCP4 0 224
val VAL-calc-slices       'get ip-src S; decl X 4; calc X = S[0] * 256 + %S[3]; set map VAL 0 %X' $TCP4 0 2563
val VAL-calc-ip6-slices   'get ip6-src S; decl X 4; calc X = S[14:16] + S[0:2]; set map VAL 0 %X' $IP6 0 0x2002
val VAL-calc-dest-slice   'decl X 4; set val X 0x11223344; calc X[1:3] = X[0] * 0x101; set map VAL 0 %X' $TCP4 0 0x11111144
val VAL-calc-mac-literal  'get src-mac M; decl X 8; calc X = M ^ 02:66:77:88:99:00; set map VAL 0 %X' $TCP4 0 0xaa
val VAL-calc-mac-48-bits  'get src-mac M; calc M = M + 0xffffff000000; set map VAL 0 %M' $TCP4 0 0x266768899aa
val VAL-calc-ip-literal   'get ip-src S; decl X 4; calc X = S - 10.1.2.0; set map VAL 0 %X' $TCP4 0 3
val VAL-calc-logic-const  "$V2; set val A 3; calc X = (A && 0) + (A || 1) * 2 + (A && 5) * 4 + (A || 0) * 8; set map VAL 0 %X" $TCP4 0 14
val VAL-calc-const-minus  "$V2; set val A 3; calc X = 10 - A; set map VAL 0 %X" $TCP4 0 7
val VAL-calc-ternary-regs "decl A 8; decl B 8; decl C 8; decl D 8; decl X 8; set val B 2; set val C 3; set val D 4; calc X = A ? 5 : B + C * D; set map VAL 0 %X" $TCP4 0 14
# deep enough to need more than five registers: spills both ways
DEEP='((((-((A % (E && 0))) / (((C * C) << 3) % ((C == E) | (A | 0)))) * ((((C >> B) | (3 << E)) < ((2 * D) / (D | E))) % (((E == 2147483648) + (D / A)) - (((A) ? (C) : (B)) - (C * 2))))) / ((-(((2 * D) * (D / C))) + (B - ~((A * C)))) == ((2 & (-(C) - (2 | C))) * ((((C && 1)) ? ((D + D)) : ((A - B))) - ((C && 2147483648) - (A - A)))))) - ((((((3 ^ E) < ((D) ? (3) : (C))) - ((C && A) << 3)) ^ (((~(E)) ? ((C * A)) : ((B && B))) | ((D & 2) & !(E)))) >> 3) - ((((((E >> A)) ? ((A == E)) : ((1 * E))) < ((D | B) - A)) && (((D * D) & (A + D)) * (((2) ? (68719476735) : (2147483648)) + (A | E)))) + ((((D + 68719476735) - (0 && D)) + ((68719476735 + E) && (B / A))) & (((0 && A) == (C >> 3)) >> 3)))))'
val VAL-calc-spill        "decl A 8; decl B 8; decl C 8; decl D 8; decl E 8; decl X 8; set val A 7; set val B 5; set val C 0x123456789; set val D 100; calc X = $DEEP; set map VAL 0 %X" $TCP4 0 0xe0000000fedcba98

tests_exit
