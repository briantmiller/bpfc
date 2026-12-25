#!/bin/bash
# Capability negotiation and payload compression of the dataplane. Two
# network namespaces joined by veth pairs:
#   dpc0 (A) <-> dpd0 (B)   10.78.0.x   carrier ethernet
#   dpc1 (A) <-> dpd1 (B)   10.78.1.x   carrier udp-inline
#
#   sudo bash tests/test-dataplane-caps.sh [-k]      (-k: keep namespaces)
#
# Compression needs bpf_loop and the BPF JIT (kernel 5.17 or newer, RHEL 9
# and 10): without them its tests are skipped.
#
# Needs: ip, ethtool, ping, nc, cmp, python3.

cd "$(dirname "$0")/.." || exit 1
BPFC=$PWD/bpfc
export BPFC     # the generator checks the kernel with this bpfc
GEN=$PWD/programs/dataplane/bpfc-dataplane-gen
STATUS="env BPFC=$PWD/bpfc $PWD/programs/dataplane/bpfc-dataplane-status"
KEEP=0; [ "$1" = "-k" ] && KEEP=1

RED='\e[31m'; GREEN='\e[32m'; YELLOW='\e[33m'; NC='\e[0m'
PASSES=0; FAILS=0
pass() { echo -e "$* ${GREEN}PASS${NC}"; PASSES=$((PASSES + 1)); }
fail() { echo -e "$* ${RED}FAIL${NC}"; FAILS=$((FAILS + 1)); }
skip() { echo -e "$* ${YELLOW}SKIP${NC}"; }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }

[ "$(id -u)" -eq 0 ] || { echo "Must be run as root"; exit 1; }
for t in ip ethtool ping nc cmp python3; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done
[ -x "$BPFC" ] || { echo "build bpfc first (make)"; exit 1; }

MAPS=/run/bpfc-dp-caps
CONF=/tmp/bpfc-dp-caps
NSA=dpca; NSB=dpcb
PING_PID=""
cleanup() {
    [ -n "$PING_PID" ] && kill $PING_PID 2>/dev/null
    ip netns del $NSA 2>/dev/null; ip netns del $NSB 2>/dev/null
    umount $MAPS 2>/dev/null; rm -rf $MAPS $CONF
}
[ $KEEP -eq 0 ] && trap cleanup EXIT
cleanup
mkdir -p $MAPS $CONF && mount -t bpf bpf $MAPS || { echo "cannot mount bpffs"; exit 1; }

A() { ip netns exec $NSA "$@"; }
B() { ip netns exec $NSB "$@"; }
for i in dpc0 dpc1 dpd0 dpd1; do declare "MP_$i=$($GEN -i $i --map-prefix)"; done
STA="$STATUS -m $MAPS -c $CONF/$NSA"
STB="$STATUS -m $MAPS -c $CONF/$NSB"

setup() {
    ip -n $1 link set $2 up
    ip -n $1 addr add $3/24 dev $2
    ip -n $1 link set dev $2 gso_max_segs 1
    ip netns exec $1 ethtool -K $2 tso off gso off gro off >/dev/null 2>&1
    ip -n $1 route replace ${3%.*}.0/24 dev $2 proto kernel scope link src $3 mtu lock 1492
}
link() {
    ip link add $1 netns $NSA type veth peer name $2 netns $NSB
    setup $NSA $1 10.78.$3.1
    setup $NSB $2 10.78.$3.2
}
ip netns add $NSA; ip netns add $NSB
ip -n $NSA link set lo up; ip -n $NSB link set lo up
link dpc0 dpd0 0
link dpc1 dpd1 1

# install <ns> <if> [generator options]; uninstall <ns> <if>
install() {
    local ns=$1 ifc=$2; shift 2
    rm -rf $CONF/$ns/$ifc; $GEN -i $ifc -m $MAPS --remove-maps >/dev/null
    $GEN -i $ifc -o $CONF/$ns "$@" >$CONF/gen.log 2>&1 || { cat $CONF/gen.log; return 1; }
    ip netns exec $ns $BPFC -i $ifc -c 2>/dev/null
    local f
    for f in $CONF/$ns/$ifc/egress/*.bpfc $CONF/$ns/$ifc/ingress/*.bpfc; do
        ip netns exec $ns $BPFC -m $MAPS -i $ifc -d $(basename $(dirname $f)) -p $(basename $f .bpfc) -f $f >/dev/null 2>&1 ||
            { echo "load failed: $f"; return 1; }
    done
}
uninstall() { ip netns exec $1 $BPFC -i $2 -c 2>/dev/null; rm -rf $CONF/$1/$2; $GEN -i $2 -m $MAPS --remove-maps >/dev/null; }
v() {
    local k=$(printf "0x%016x" $2)
    local x=$($BPFC -m $MAPS -r $1 2>/dev/null | awk -v k=$k '$3 == k {print $6}')
    [ -n "$x" ] && echo $((16#${x#0x})) || echo 0
}
# wait_for <seconds> <command...>: until the command succeeds
wait_for() { local n=$(( $1 * 5 )); shift; while [ $n -gt 0 ]; do "$@" && return 0; sleep 0.2; n=$((n - 1)); done; return 1; }
has() { [ $(( $(v $1 $2) & $3 )) -ne 0 ]; }       # has <map> <key> <bits>
hasnt() { [ $(( $(v $1 $2) & $3 )) -eq 0 ]; }
atleast() { [ "$(v $1 $2)" -ge $3 ]; }               # atleast <map> <key> <n>
is0() { [ "$(v $1 $2)" -eq 0 ]; }
verify() {   # verify <ns> <dst> <port> <count> <pps> <size> <kind>: "delivered-permille corrupt"
    ip netns exec $NSB python3 -I tests/udp-verify.py recv $3 $(( $4 / $5 + 4 )) > $CONF/verify.txt &
    local rp=$! n=50
    # until the receiver listens (python starts slowly on a busy host)
    while [ $n -gt 0 ] && ! ip netns exec $NSB ss -Hlun "sport = :$3" | grep -q .; do sleep 0.1; n=$((n - 1)); done
    ip netns exec $1 python3 -I tests/udp-verify.py send $2 $3 $4 $5 $6 $7
    wait $rp
    awk -v n=$4 '{printf "%d %d\n", $4 * 1000 / n, $6}' $CONF/verify.txt
}
if nc -h 2>&1 | grep -q -- '--send-only'; then NC_SEND="nc --send-only"; else NC_SEND="nc -N"; fi
tcp_copy() {   # tcp_copy <port> <dst> <src file> <dst file> <timeout>
    rm -f "$4"
    ip netns exec $NSB timeout $5 nc -l -p $1 > "$4" & local rp=$!
    sleep 0.5
    ip netns exec $NSA timeout $5 $NC_SEND $2 $1 < "$3"
    wait $rp
}
# loss <ns> <if> <bp>: drop that share of the frames arriving on <if>
loss() {
    ip netns exec $1 $BPFC -m $MAPS -i $2 -d ingress -p 50 \
        "get map LOSSC_$2 1 P; get random R; calc mod R 10000; if R lt %P; drop; end-if; continue" >/dev/null 2>&1
    $BPFC -m $MAPS -w LOSSC_$2 1 $3 >/dev/null
}
# a text file that compresses (and differs line by line)
python3 -c "
import random
r = random.Random(7)
with open('$CONF/text.txt', 'w') as f:
    for i in range(40000):
        f.write('%d,host-%02d,GET /api/v1/items/%d HTTP/1.1,200,%d\n' % (i, r.randrange(30), r.randrange(5000), r.randrange(100000)))
"
head -c 1000000 /dev/urandom > $CONF/random.bin

# Kernel support for compression, as the generator decides it.
COMP=0 COMP_WHY=""
$GEN -i dpc0 -o - --compress-out on 2>$CONF/w.txt | grep -q 'comp_ok=1' && COMP=1
[ $COMP -eq 1 ] || COMP_WHY=$(sed -n 's/.*compression is off: //p' $CONF/w.txt | head -1)

echo "== generator"
check "capability settings in the header" sh -c "$GEN -i x0 -o - | grep -q 'caps_want=[0-9]* caps_accept=[0-9]* caps_supported='"
hdr() { $GEN -i x0 -o - "${@:2}" | sed -n "s/^# dataplane: .* $1=\([0-9]*\) .*/\1/p" | head -1; }
check "fec-in refuse clears only the FEC accept bit" [ $(( $(hdr caps_accept) & ~$(hdr caps_accept --fec-in refuse) )) -eq 4 ]
check "fec-out off clears only the FEC send bit" [ $(( $(hdr caps_want) & ~$(hdr caps_want --fec-out off) )) -eq 4 ]
check "udp carrier needs the shim both ways" sh -c "$GEN -i x0 -o - --carrier udp --peer 192.0.2.1 --local-address 192.0.2.2 --protect 10.0.0.0/8 --shim-in refuse 2>&1 | grep -qi 'shim'"
check "compress-exclude is checked" sh -c "$GEN -i x0 -o - --compress-exclude tcp/99999 2>&1 | grep -q 'not esp, ah, tcp/PORT or udp/PORT'"
check "compress-support no: no compression programs" sh -c "$GEN -i x0 -o $CONF/g --compress-support no >/dev/null && ! ls $CONF/g/x0/egress | grep -q 98 && ! ls $CONF/g/x0/ingress | grep -q 140"
rm -rf $CONF/g

echo "== one side only: plain traffic"
install $NSA dpc0 --compress-out on || fail "install A"
check "ping B with only A running the dataplane" A ping -c 3 -i 0.3 -W 1 -q 10.78.0.2
check "A sends CAPS to the silent peer" wait_for 3 atleast ${MP_dpc0}_tx 72 1
check "A sends plain until the peer answers ($(v ${MP_dpc0}_tx 86) packets)" [ "$(v ${MP_dpc0}_tx 86)" -ge 3 ]
check "A uses no feature yet" [ "$(v ${MP_dpc0}_tx 74)" -eq 0 ]
check "A did not compress" [ "$(v ${MP_dpc0}_tx 92)" -eq 0 ]

echo "== both sides: negotiation"
install $NSB dpd0 || fail "install B"
# CAPS ride on traffic (a copy of a packet going out): keep some flowing
# both ways while settings change
A ping -q -i 0.2 10.78.0.2 >/dev/null 2>&1 & PING_PID=$!
A ping -c 2 -i 0.3 -W 1 -q 10.78.0.2 >/dev/null
check "A: B confirmed the CAPS of A" wait_for 5 atleast ${MP_dpc0}_tx 79 1
check "B: A confirmed the CAPS of B" wait_for 5 atleast ${MP_dpd0}_tx 79 1
check "A -> B uses shim, int, fec, arq" wait_for 5 has ${MP_dpc0}_tx 74 15
check "B -> A uses shim, int, fec, arq" wait_for 5 has ${MP_dpd0}_tx 74 15
check "ping through the dataplane" A ping -c 3 -i 0.3 -W 1 -q 10.78.0.2
n0=$(v ${MP_dpc0}_tx 2)
A ping -c 3 -i 0.2 -W 1 -q 10.78.0.2 >/dev/null
check "packets now encapsulated" [ "$(v ${MP_dpc0}_tx 2)" -gt "$n0" ]
check "status shows the features" sh -c "$STA detail dpc0 | grep -q 'using: shim int fec arq'"

echo "== per direction: B refuses FEC from A"
$STB set dpd0 fec-in refuse >/dev/null
check "A stops using FEC towards B" wait_for 5 hasnt ${MP_dpc0}_tx 74 4
check "B still uses FEC towards A" has ${MP_dpd0}_tx 74 4
check "B keeps decoding FEC for caps-grace" sh -c "[ \$(( $(v ${MP_dpd0}_rx 98) & 4 )) -ne 0 ]"
$STA set dpc0 fec-mode on >/dev/null
p0=$(v ${MP_dpc0}_tx 9)
r=$(verify $NSA 10.78.0.2 5300 400 400 1200 random)
check "A sends no parity although fec-mode on ($(( $(v ${MP_dpc0}_tx 9) - p0 )))" [ "$(v ${MP_dpc0}_tx 9)" -eq "$p0" ]
check "traffic flows without FEC ($r)" [ "${r%% *}" -ge 990 -a "${r##* }" -eq 0 ]
$STB set dpd0 fec-in accept >/dev/null
check "A uses FEC again once B accepts it" wait_for 5 has ${MP_dpc0}_tx 74 4
r=$(verify $NSA 10.78.0.2 5301 400 400 1200 random)
check "A sends parity again ($(v ${MP_dpc0}_tx 9))" [ "$(v ${MP_dpc0}_tx 9)" -gt "$p0" ]
$STA unset dpc0 fec-mode >/dev/null
$STA set dpc0 arq-out off >/dev/null
check "arq-out off: A stops ARQ towards B" wait_for 5 hasnt ${MP_dpc0}_tx 74 8
check "arq-out off: B still uses ARQ towards A" has ${MP_dpd0}_tx 74 8
$STA unset dpc0 arq-out >/dev/null
check "unset arq-out: back on" wait_for 5 has ${MP_dpc0}_tx 74 8
$STB set dpd0 shim-in refuse >/dev/null
check "shim-in refuse: A sends plain" wait_for 5 hasnt ${MP_dpc0}_tx 74 1
p=$(v ${MP_dpc0}_tx 86)
check "ping with A sending plain" A ping -c 3 -i 0.2 -W 1 -q 10.78.0.2
check "plain packets counted" [ "$(v ${MP_dpc0}_tx 86)" -gt "$p" ]
$STB unset dpd0 shim-in >/dev/null
check "shim back" wait_for 5 has ${MP_dpc0}_tx 74 1

if [ $COMP -eq 1 ]; then
    echo "== compression"
    check "A -> B compresses (B accepts)" wait_for 5 has ${MP_dpc0}_tx 74 64
    check "B -> A does not (B does not send it)" hasnt ${MP_dpd0}_tx 74 64
    c0=$(v ${MP_dpc0}_tx 92); o0=$(v ${MP_dpc0}_tx 99); b0=$(v ${MP_dpc0}_tx 96)
    r=$(verify $NSA 10.78.0.2 5310 1000 500 1400 text)
    saved=$(( $(v ${MP_dpc0}_tx 96) - b0 )); offered=$(( $(v ${MP_dpc0}_tx 99) - o0 ))
    check "compressible datagrams arrive intact ($r)" [ "${r%% *}" -ge 995 -a "${r##* }" -eq 0 ]
    check "they were compressed ($(( $(v ${MP_dpc0}_tx 92) - c0 )) of 1000)" [ $(( $(v ${MP_dpc0}_tx 92) - c0 )) -ge 900 ]
    check "B decompressed them ($(v ${MP_dpd0}_rx 101)), none failed" [ "$(v ${MP_dpd0}_rx 101)" -ge 900 -a "$(v ${MP_dpd0}_rx 102)" -eq 0 ]
    check "saved more than half the bytes ($saved of $offered)" [ $(( saved * 2 )) -gt $offered ]
    n0=$(v ${MP_dpc0}_tx 91)
    r=$(verify $NSA 10.78.0.2 5311 300 300 1400 random)
    check "random datagrams intact ($r)" [ "${r%% *}" -ge 990 -a "${r##* }" -eq 0 ]
    check "random data is not compressed" [ $(( $(v ${MP_dpc0}_tx 91) - n0 )) -ge 4 ]
    check "a flow that does not compress is left alone ($(v ${MP_dpc0}_tx 94))" [ "$(v ${MP_dpc0}_tx 94)" -ge 250 ]
    tcp_copy 5320 10.78.0.2 $CONF/text.txt $CONF/rx.txt 60
    check "TCP text file intact" cmp -s $CONF/text.txt $CONF/rx.txt
    check "TCP segments compressed ($(v ${MP_dpc0}_tx 92))" [ "$(v ${MP_dpc0}_tx 92)" -ge 1500 ]
    A ethtool -K dpc0 tx off >/dev/null
    tcp_copy 5321 10.78.0.2 $CONF/text.txt $CONF/rx.txt 60
    check "TCP intact without checksum offload" cmp -s $CONF/text.txt $CONF/rx.txt
    A ethtool -K dpc0 tx on >/dev/null
    tcp_copy 5322 10.78.0.2 $CONF/random.bin $CONF/rx.bin 60
    check "TCP random file intact" cmp -s $CONF/random.bin $CONF/rx.bin
    e0=$(v ${MP_dpc0}_tx 97)
    tcp_copy 443 10.78.0.2 $CONF/text.txt $CONF/rx.txt 60
    check "tcp/443 intact" cmp -s $CONF/text.txt $CONF/rx.txt
    check "tcp/443 excluded ($(( $(v ${MP_dpc0}_tx 97) - e0 )))" [ $(( $(v ${MP_dpc0}_tx 97) - e0 )) -ge 500 ]
    B ip xfrm state flush 2>/dev/null
    echo "-- with loss (FEC and ARQ repair compressed packets)"
    $STA set dpc0 fec-mode on >/dev/null
    loss $NSB dpd0 300
    c0=$(v ${MP_dpc0}_tx 92); f0=$(( $(v ${MP_dpd0}_rx 6) + $(v ${MP_dpd0}_rx 7) ))
    r=$(verify $NSA 10.78.0.2 5330 2000 500 1400 text)
    check "3 % loss: compressed datagrams arrive intact ($r)" [ "${r%% *}" -ge 990 -a "${r##* }" -eq 0 ]
    f1=$(( $(v ${MP_dpd0}_rx 6) + $(v ${MP_dpd0}_rx 7) - f0 ))
    check "repaired by FEC and ARQ ($f1; $(v ${MP_dpd0}_rx 6) by FEC in all), no failed decompress" [ $f1 -gt 20 -a "$(v ${MP_dpd0}_rx 102)" -eq 0 ]
    tcp_copy 5331 10.78.0.2 $CONF/text.txt $CONF/rx.txt 90
    check "3 % loss: TCP text file intact" cmp -s $CONF/text.txt $CONF/rx.txt
    loss $NSB dpd0 0
    $STA unset dpc0 fec-mode >/dev/null
    echo "-- rate limit"
    $STA set dpc0 compress-max-rate 1m >/dev/null
    s0=$(v ${MP_dpc0}_tx 93)
    verify $NSA 10.78.0.2 5340 2000 800 1400 text >/dev/null
    check "above compress-max-rate compression pauses ($(( $(v ${MP_dpc0}_tx 93) - s0 )) skipped)" [ $(( $(v ${MP_dpc0}_tx 93) - s0 )) -ge 500 ]
    $STA unset dpc0 compress-max-rate >/dev/null
    sleep 1; verify $NSA 10.78.0.2 5341 20 20 1400 text >/dev/null
    check "below it again: resumes" [ "$(v ${MP_dpc0}_tx 90)" -eq 0 ]
    echo "-- survey, refuse"
    $STA set dpc0 compress-out survey >/dev/null
    c0=$(v ${MP_dpc0}_tx 92); s0=$(v ${MP_dpc0}_tx 95)
    r=$(verify $NSA 10.78.0.2 5350 300 300 1400 text)
    check "survey: nothing compressed, $(( $(v ${MP_dpc0}_tx 95) - s0 )) would be" [ "$(v ${MP_dpc0}_tx 92)" -eq "$c0" -a $(( $(v ${MP_dpc0}_tx 95) - s0 )) -ge 250 ]
    check "status shows the survey" sh -c "$STA detail dpc0 | grep -q 'would compress'"
    $STA set dpc0 compress-out on >/dev/null
    $STB set dpd0 compress-in refuse >/dev/null
    check "compress-in refuse: A stops compressing" wait_for 5 hasnt ${MP_dpc0}_tx 74 64
    c0=$(v ${MP_dpc0}_tx 92)
    r=$(verify $NSA 10.78.0.2 5351 300 300 1400 text)
    echo "   A tx74=$(v ${MP_dpc0}_tx 74) B rx97=$(v ${MP_dpd0}_rx 97) B rx98=$(v ${MP_dpd0}_rx 98) B rx100=$(v ${MP_dpd0}_rx 100) B rx102=$(v ${MP_dpd0}_rx 102) A plain=$(v ${MP_dpc0}_tx 86) A sent=$(v ${MP_dpc0}_tx 2) B rx2=$(v ${MP_dpd0}_rx 2)"
    check "refused: sent uncompressed ($r)" [ "$(v ${MP_dpc0}_tx 92)" -eq "$c0" -a "${r%% *}" -ge 990 ]
    $STB unset dpd0 compress-in >/dev/null
    check "accepted again: compressing" wait_for 5 has ${MP_dpc0}_tx 74 64
    echo "-- udp-inline carrier"
    install $NSA dpc1 --carrier udp-inline --protect 10.78.1.0/24 --compress-out on || fail "install A dpc1"
    install $NSB dpd1 --carrier udp-inline --protect 10.78.1.0/24 || fail "install B dpd1"
    A ping -c 2 -i 0.3 -W 1 -q 10.78.1.2 >/dev/null
    check "udp-inline: negotiated with compression" wait_for 6 has ${MP_dpc1}_tx 74 79
    r=$(verify $NSA 10.78.1.2 5360 1000 500 1400 text)
    check "udp-inline: compressed datagrams intact ($r, $(v ${MP_dpc1}_tx 92) compressed)" [ "${r%% *}" -ge 995 -a "${r##* }" -eq 0 -a "$(v ${MP_dpc1}_tx 92)" -ge 900 ]
    tcp_copy 5361 10.78.1.2 $CONF/text.txt $CONF/rx.txt 60
    check "udp-inline: TCP text file intact" cmp -s $CONF/text.txt $CONF/rx.txt
    uninstall $NSA dpc1; uninstall $NSB dpd1
else
    skip "compression tests (${COMP_WHY:-needs bpf_loop and the BPF JIT})"
fi

kill $PING_PID 2>/dev/null; PING_PID=""
echo "== the peer goes away"
$STA set dpc0 caps-timeout 2s >/dev/null
uninstall $NSB dpd0
A ping -c 2 -i 0.3 -W 1 -q 10.78.0.2 >/dev/null
check "A forgets the peer after caps-timeout" wait_for 6 is0 ${MP_dpc0}_tx 74
check "and traffic flows plain again" A ping -c 3 -i 0.3 -W 1 -q 10.78.0.2
check "status: waiting for the peer" sh -c "$STA detail dpc0 | grep -q 'no CAPS from the peer yet'"

echo
echo "passed $PASSES, failed $FAILS"
[ $FAILS -eq 0 ]
