#!/bin/bash
#
# portscan-guard (programs/portscan-guard) with bpfc-portscanctl: per-address
# and per-prefix tracking, blocking, and the control commands, with packets
# built by tests/keys-send.py.
#
#   PA pa0 10.66.0.1 ---- pr0 10.66.0.2  PR (guard on pr0 ingress)

cd "$(dirname "$0")/.." || exit 1
source tests/lib.sh
require_root portscan
require_cmds portscan python3 ip tc

BPFC=$PWD/bpfc
# The programs as bpfc-portscan-gen writes them, including the source tree's
# share/ instead of /usr/share/bpfc/portscan-guard.
EXAMPLES=$PWD/programs/portscan-guard/examples/interfaces.d
GEN="$PWD/programs/portscan-guard/bpfc-portscan-gen --programs-dir $PWD/programs/portscan-guard/share"
GENDIR=/tmp/bpfc-portscan-gen0-$$
PROG=$GENDIR/pr0/ingress/30.bpfc
EGRESS=$GENDIR/pr0/egress/30.bpfc
CTL_BIN=$PWD/programs/portscan-guard/bpfc-portscanctl
SEND=$PWD/tests/keys-send.py
MAPS=/run/bpfc-portscan-$$
cleanup() {
	for n in PA PR; do ip netns del $n 2>/dev/null; done
	umount $MAPS 2>/dev/null; rmdir $MAPS 2>/dev/null
}
trap 'cleanup; rm -rf "${GENDIR:?}"; rm -f "$TESTS_FAILED_FILE"' EXIT
cleanup
mkdir -p $MAPS && mount -t bpf bpffs $MAPS || { test_fail "mount bpffs"; exit 1; }

$GEN -i pr0 -o $GENDIR >/dev/null || test_fail "bpfc-portscan-gen"
echo "== the examples are the generator's default output"
check "examples/eth0 = bpfc-portscan-gen -i eth0" eval 'diff <(programs/portscan-guard/bpfc-portscan-gen -i eth0 -o - | sed "s|^# Regenerate rather than edit: .*|# Regenerate rather than edit: bpfc-portscan-gen -i eth0|") <(echo "### eth0/ingress/30.bpfc"; cat $EXAMPLES/eth0/ingress/30.bpfc; echo "### eth0/egress/30.bpfc"; cat $EXAMPLES/eth0/egress/30.bpfc)'

echo "== loads (verifier) on each hook"
for h in ingress egress xdp; do
	if $BPFC -m $MAPS -T -d $h -f $PROG >/dev/null 2>&1; then test_pass "load-$h"
	else test_fail "load-$h"; $BPFC -m $MAPS -T -d $h -f $PROG 2>&1 | tail -2; fi
done
check "load-egress-companion" eval "$BPFC -m $MAPS -T -d egress -f $EGRESS >/dev/null"

for n in PA PR; do ip netns add $n; ip -n $n link set lo up; done
ip link add pa0 netns PA type veth peer name pr0 netns PR
ip -n PA link set pa0 up; ip -n PR link set pr0 up
ip -n PA addr add 10.66.0.1/24 dev pa0; ip -n PR addr add 10.66.0.2/24 dev pr0
RMAC=$(ip -n PR -o link show pr0 | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')
R() { ip netns exec PR "$@"; }
send() { ip netns exec PA python3 -I $SEND pa0 $RMAC "$@"; sleep 0.3; }
CTL() { R "$CTL_BIN" --bpfc $BPFC --map-dir $MAPS "$@"; }
# the guard at 30; priority 200 counts what it let through, per source address
attach() {
	local err
	err=$(R $BPFC -m $MAPS -i pr0 -d ingress -p 30 -f "${1:-$PROG}" 2>&1 >/dev/null) || test_fail "attach guard"
	! grep -q Warning <<< "$err" || { test_fail "attach guard: compiler warning"; echo "$err" | head -4; }
	R $BPFC -m $MAPS -i pr0 -d ingress -p 200 "match ip; count PASS ip-src; end-match" >/dev/null || test_fail "attach counter"
	# Scores count in fixed windows; a one-day window keeps a test's contacts
	# from straddling a window boundary, which splits a score in two.
	CTL set window 86400 >/dev/null
}
reset() { R $BPFC -i pr0 -c; R $BPFC -i pr0 -d egress -c; rm -f "${MAPS:?}"/[A-Z]*; }
AMAC=$(ip -n PA -o link show pa0 | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')
# out SPEC...: frames leaving pr0 (through its TC egress) towards PA
out() { R python3 -I $SEND pr0 $AMAC "$@"; sleep 0.3; }
stat() { CTL stats | awk -v t="$1" 'index($0, t) { print $NF }'; }
# passed ADDR: packets from ADDR that got past the guard
passed() {
	local k v
	k=$(printf '0x%016x' $(( $(echo "$1" | awk -F. '{print ($1*16777216)+($2*65536)+($3*256)+$4}') )))
	v=$($BPFC -m $MAPS -r PASS | awk -v k="$k" '$3 == k {print $6}')
	echo $(( ${v:-0} ))
}
# scan NET N PORT0: N SYNs, from NET.1 .. NET.N, each to its own port
scan() {
	local specs=() i
	for i in $(seq 1 $2); do specs+=(proto=tcp,tcpflags=2,src=$1.$i,dst=10.66.0.2,sport=33000,dport=$(( $3 + i ))); done
	send "${specs[@]}"
}
# has CMD REGEX / hasnt CMD REGEX: bpfc-portscanctl CMD output matches (or not)
has() { local c=$1; shift; CTL $c | grep -qE "$@"; }
hasnt() { ! has "$@"; }
fails() { ! CTL "$@" >/dev/null 2>&1; }
syn() { send proto=tcp,tcpflags=2,src=$1,dst=10.66.0.2,sport=33001,dport=${2:-80}; }

attach

echo "== defaults: monitor mode, /32"
check "config: prefix /32" has config 'source prefix length \(1\.\.32\) = /32'
check "config: mode monitor" has config '= monitor'
specs=()
for p in $(seq 40001 40014); do specs+=(proto=tcp,tcpflags=2,src=10.77.9.9,dst=10.66.0.2,sport=33000,dport=$p); done
send "${specs[@]}"
syn 10.77.9.9
check "monitor: a host over the threshold is SUSPECT" has status '^10\.77\.9\.9 +SUSPECT'
check "monitor: nothing dropped (15 of 15 passed)" [ "$(passed 10.77.9.9)" -eq 15 ]

echo "== /32: a scan spread over 20 addresses of one /24 is not detected"
scan 10.77.1 20 41000
check "no SUSPECT or BLOCKED 10.77.1.x" hasnt status '^10\.77\.1\.[0-9]+ +(SUSPECT|BLOCKED)'
check "each address tracked with score 1" [ "$(CTL status | grep -cE '^10\.77\.1\.[0-9]+ +TRACKING +1 ')" -eq 20 ]

echo "== set prefix and mode"
CTL set prefix 24 >/dev/null
CTL set mode block >/dev/null
check "config: prefix /24" has config '= /24'
check "set prefix 0 refused" fails set prefix 0
check "set prefix 33 refused" fails set prefix 33
check "set prefix /16 accepted" eval 'CTL set prefix /16 >/dev/null && has config "= /16" && CTL set prefix 24 >/dev/null'

echo "== /24: the same spread scan is added up and blocks the whole /24"
scan 10.77.2 20 42000
CTL status > /tmp/ps-status.$$
check "10.77.2.0/24 BLOCKED" grep -qE '^10\.77\.2\.0/24 +BLOCKED' /tmp/ps-status.$$
check "status shows the last host of the /24" grep -qE '^10\.77\.2\.0/24 +BLOCKED +[0-9]+ +[0-9]+ +10\.77\.2\.[0-9]+ +TCP/' /tmp/ps-status.$$
check "status header names the prefix" grep -q 'tracked per /24' /tmp/ps-status.$$
rm -f /tmp/ps-status.$$
n=0; for i in $(seq 1 20); do n=$(( n + $(passed 10.77.2.$i) )); done
check "the first 11 contacts passed, the rest dropped ($n passed)" [ $n -eq 11 ]
syn 10.77.2.200
check "another host of the blocked /24 is dropped" [ "$(passed 10.77.2.200)" -eq 0 ]
syn 10.77.3.1
check "a host of the next /24 passes" [ "$(passed 10.77.3.1)" -eq 1 ]
check "flows lists the /24" has flows '^10\.77\.2\.0/24 +TCP +420'

echo "== /24: many hosts reaching one port (NAT pool) count that port once"
specs=()
for i in $(seq 1 40); do specs+=(proto=tcp,tcpflags=2,src=10.77.5.$i,dst=10.66.0.2,sport=33000,dport=443); done
send "${specs[@]}"
check "10.77.5.0/24 TRACKING with score 1" has status '^10\.77\.5\.0/24 +TRACKING +1 '
n=0; for i in $(seq 1 40); do n=$(( n + $(passed 10.77.5.$i) )); done
check "all 40 passed ($n)" [ $n -eq 40 ]

echo "== unblock, manual blocks, clear"
check "unblock 10.77.2.0/24" eval 'CTL unblock 10.77.2.0/24 | grep -q "for 10.77.2.0/24"'
syn 10.77.2.201 42001   # a port the /24 already reached: not a new contact
check "the /24 passes after unblock" [ "$(passed 10.77.2.201)" -eq 1 ]
CTL block 10.77.4.5 >/dev/null
syn 10.77.4.5; syn 10.77.4.6
check "manual /32 block under /24: that host dropped" [ "$(passed 10.77.4.5)" -eq 0 ]
check "manual /32 block under /24: its neighbour passes" [ "$(passed 10.77.4.6)" -eq 1 ]
check "block 10.77.0.0/16 refused under /24" fails block 10.77.0.0/16
check "block normalises host bits" eval 'CTL block 10.77.6.99/24 60 | grep -q "Blocked 10.77.6.0/24 for 60"'
syn 10.77.6.1
check "manual /24 block drops" [ "$(passed 10.77.6.1)" -eq 0 ]
check "unblock ADDR clears its /32 and its /24" eval 'CTL unblock 10.77.6.1 | grep -q "10.77.6.1 10.77.6.0/24"'
syn 10.77.6.2
check "the /24 passes after unblock ADDR" [ "$(passed 10.77.6.2)" -eq 1 ]
scan 10.77.7 20 43000
check "10.77.7.0/24 blocked again" has status '^10\.77\.7\.0/24 +BLOCKED'
check "clear 10.77.7.0/24" eval 'CTL clear 10.77.7.0/24 | grep -qE "Cleared 10.77.7.0/24: .* 1 score bucket.* 12 flow tuple"'
check "cleared /24 gone from status and flows" eval 'hasnt status "^10\.77\.7\." && hasnt flows "^10\.77\.7\."'

echo "== changing the prefix: blocks of another length are INACTIVE"
scan 10.77.8 20 44000
CTL set prefix 16 >/dev/null
check "the /24 block is listed INACTIVE under /16" has status '^10\.77\.8\.0/24 +INACTIVE'
syn 10.77.8.50
check "and no longer enforced" [ "$(passed 10.77.8.50)" -eq 1 ]
syn 10.77.4.5
check "manual /32 block still enforced under /16" [ "$(passed 10.77.4.5)" -eq 0 ]

echo "== /32 again: per-address behaviour as before"
reset; attach
CTL set mode block >/dev/null
specs=()
for p in $(seq 45001 45012); do specs+=(proto=tcp,tcpflags=2,src=10.77.10.1,dst=10.66.0.2,sport=33000,dport=$p); done
send "${specs[@]}"; syn 10.77.10.1; syn 10.77.10.2
check "the scanning address is BLOCKED (bare address in status)" has status '^10\.77\.10\.1 +BLOCKED'
check "11 of its 13 packets passed" [ "$(passed 10.77.10.1)" -eq 11 ]
check "its neighbour passes" [ "$(passed 10.77.10.2)" -eq 1 ]
send proto=udp,src=10.77.10.3,dst=10.66.0.2,dport=53
check "UDP from another address passes" [ "$(passed 10.77.10.3)" -eq 1 ]

echo "== UDP: without the egress program, DNS answers look like a scan"
reset; attach
CTL set mode block >/dev/null
specs=()
for i in $(seq 1 15); do specs+=(proto=udp,src=10.77.53.53,dst=10.66.0.2,sport=53,dport=$((33000 + i * 7))); done
send "${specs[@]}"
check "the resolver is BLOCKED" has status '^10\.77\.53\.53 +BLOCKED'

echo "== UDP: with the egress program, answers to our queries are trusted"
reset; attach
R $BPFC -m $MAPS -i pr0 -d egress -p 30 -f $EGRESS >/dev/null || test_fail "attach egress"
CTL set mode block >/dev/null
q=(); a=()
for i in $(seq 1 15); do
	q+=(proto=udp,src=10.66.0.2,dst=10.77.53.53,sport=$((33000 + i * 7)),dport=53)
	a+=(proto=udp,src=10.77.53.53,dst=10.66.0.2,sport=53,dport=$((33000 + i * 7)))
done
out "${q[@]}"
check "udp lists 15 trusted flows" [ "$(CTL udp | grep -c '^10\.77\.53\.53 .* trusted')" -eq 15 ]
send "${a[@]}"
check "all 15 answers passed" [ "$(passed 10.77.53.53)" -eq 15 ]
check "the resolver is not tracked" hasnt status '^10\.77\.53\.53 '
check "stats: 15 trusted UDP replies" [ "$(stat 'trusted UDP replies')" -eq 15 ]
check "stats: no untrusted UDP" [ "$(stat 'UDP packets observed')" -eq 0 ]

echo "== UDP: what is not an answer is still scored"
specs=()
for i in $(seq 1 15); do specs+=(proto=udp,src=10.77.54.54,dst=10.66.0.2,sport=53,dport=$((40000 + i))); done
send "${specs[@]}"
check "port 53 answers nobody asked for: BLOCKED" has status '^10\.77\.54\.54 +BLOCKED'
check "11 of them passed" [ "$(passed 10.77.54.54)" -eq 11 ]
u=$(stat 'UDP packets observed')
send proto=udp,src=10.77.53.53,dst=10.66.0.2,sport=54,dport=33007
check "a queried resolver from another port is untrusted" [ "$(stat 'UDP packets observed')" -eq $((u + 1)) ]
send proto=udp,src=10.77.53.99,dst=10.66.0.2,sport=53,dport=33007
check "another address to a queried port is untrusted" [ "$(stat 'UDP packets observed')" -eq $((u + 2)) ]

echo "== UDP: an answer passes while its source is blocked"
out proto=udp,src=10.66.0.2,dst=10.77.54.54,sport=45000,dport=53
send proto=udp,src=10.77.54.54,dst=10.66.0.2,sport=53,dport=45000
check "answer from the blocked resolver passed" [ "$(passed 10.77.54.54)" -eq 12 ]
send proto=udp,src=10.77.54.54,dst=10.66.0.2,sport=53,dport=45001
check "other packets from it are still dropped" [ "$(passed 10.77.54.54)" -eq 12 ]
check "and the block stays" has status '^10\.77\.54\.54 +BLOCKED'

echo "== UDP: the trust expires"
check "set udp-timeout 1" eval 'CTL set udp-timeout 1 >/dev/null && has config "UDP reply trust timeout \(seconds\) = 1$"'
check "set udp-timeout 0 refused" fails set udp-timeout 0
out proto=udp,src=10.66.0.2,dst=10.77.55.55,sport=46000,dport=123
sleep 2.2
before=$(stat 'trusted UDP replies')
send proto=udp,src=10.77.55.55,dst=10.66.0.2,sport=123,dport=46000
check "an answer after the timeout is not trusted" [ "$(stat 'trusted UDP replies')" -eq "$before" ]
check "and is tracked as a contact" has status '^10\.77\.55\.55 +TRACKING'
check "udp --all lists it expired" eval 'CTL udp --all | grep -qE "^10\.77\.55\.55 +123 +46000 .* expired"'

R $BPFC -i pr0 -d egress -c
echo "== instant ports"
reset; attach
CTL set prefix 24 >/dev/null
syn 10.77.61.1 23
check "monitor: an instant port only counts" [ "$(passed 10.77.61.1)" -eq 1 ]
check "monitor: no block" hasnt status '^10\.77\.61\.1 +BLOCKED'
check "stats: 1 instant-port contact" [ "$(stat 'instant-port contacts')" -eq 1 ]
CTL set mode block >/dev/null
syn 10.77.60.1 23
check "one SYN to tcp/23 blocks the address" has status '^10\.77\.60\.1 +BLOCKED'
check "  and the SYN itself was dropped" [ "$(passed 10.77.60.1)" -eq 0 ]
syn 10.77.60.2 80
check "  a forged-looking single packet never blocks the /24 (neighbour passes)" [ "$(passed 10.77.60.2)" -eq 1 ]
check "  the /24 is scored as usual (telnet 3 + port 80 1)" has status '^10\.77\.60\.0/24 +TRACKING +4 '
syn 10.77.60.1 80
check "  the blocked address stays dropped" [ "$(passed 10.77.60.1)" -eq 0 ]
for p in 2323 513 5555 37215 31337 79 19; do syn 10.77.65.$((p % 250 + 1)) $p; done
n=0; for p in 2323 513 5555 37215 31337 79 19; do n=$(( n + $(passed 10.77.65.$((p % 250 + 1))) )); done
check "built-in instant ports 2323 513 5555 37215 31337 79 19 all blocked ($n passed)" [ $n -eq 0 ]
send proto=udp,src=10.77.66.1,dst=10.66.0.2,dport=23
check "UDP 23 is not instant by default" [ "$(passed 10.77.66.1)" -eq 1 ]
syn 10.77.66.2 22
check "a weight-2 port is not instant" [ "$(passed 10.77.66.2)" -eq 1 ]
# reset mode: count TCP arriving back at PA (only the guard's RST/ACK replies).
# len=0: the guard resets only SYNs without data and drops the others.
ip netns exec PA $BPFC -m $MAPS -i pa0 -d ingress -p 10 "match ip; match tcp; count RSTBACK ip-src; end-match; end-match" >/dev/null || test_fail "attach RST counter"
CTL set mode reset >/dev/null
send proto=tcp,tcpflags=2,src=10.77.69.1,dst=10.66.0.2,sport=33333,dport=23,len=0
check "reset mode: a telnet SYN gets a TCP reset back" [ "$($BPFC -m $MAPS -r RSTBACK | awk '$3 == "0x000000000a420002" { print $6 }' | xargs printf '%d')" -eq 1 ]
check "  and its address is blocked" has status '^10\.77\.69\.1 +TCP-RST'
ip netns exec PA $BPFC -i pa0 -c
CTL set mode block >/dev/null

echo "== port table"
check "port add udp/1900 instant" eval 'CTL port add udp/1900 instant | grep -q "instant"'
send proto=udp,src=10.77.62.1,dst=10.66.0.2,dport=1900
check "  a UDP 1900 packet now blocks its address" has status '^10\.77\.62\.1 +BLOCKED'
CTL port add tcp/23 1 >/dev/null
syn 10.77.67.1 23
check "port add tcp/23 1: telnet no longer instant" [ "$(passed 10.77.67.1)" -eq 1 ]
check "  and weighs 1" has status '^10\.77\.67\.0/24 +TRACKING +1 '
CTL port del tcp/23 >/dev/null
syn 10.77.67.9 23
check "port del tcp/23: instant again" [ "$(passed 10.77.67.9)" -eq 0 ]
check "port del of a missing entry fails" fails port del tcp/23
CTL port add tcp/22 0 >/dev/null
syn 10.77.63.1 22
check "port add tcp/22 0: SSH is not scored" has status '^10\.77\.63\.0/24 +ALLOWED +0 '
CTL port add tcp/2323 0 dev pr0 >/dev/null
syn 10.77.68.1 2323
check "port add tcp/2323 0 dev pr0: the interface entry wins" [ "$(passed 10.77.68.1)" -eq 1 ]
check "port list" eval 'CTL port list | grep -qE "^pr0 +tcp/2323 +0 +no" && CTL port list | grep -qE "^all +udp/1900 +3 +yes" && CTL port list | grep -qE "^all +tcp/22 +0 +no"'
check "port add: bad protocol refused" fails port add icmp/1 2
check "port add: bad weight refused" fails port add tcp/80 70000
check "port add: unknown interface refused" fails port add tcp/80 2 dev nosuch0

echo "== allowlist"
check "allow add 10.77.53.0/24" eval 'CTL allow add 10.77.53.9/24 | grep -q "Allowlisted 10.77.53.0/24"'
syn 10.77.53.53 23
check "a forged telnet SYN from an allowlisted resolver passes" [ "$(passed 10.77.53.53)" -eq 1 ]
check "  and blocks nothing" hasnt status '^10\.77\.53\.'
scan 10.77.53 15 47000
n=0; for i in $(seq 1 15); do n=$(( n + $(passed 10.77.53.$i) )); done
check "a 15-port scan from the allowlisted /24 passes ($n)" [ $n -eq 15 ]
check "stats: allowlisted packets counted" [ "$(stat 'allowlisted packets')" -eq 16 ]
check "block of an allowlisted address refused" fails block 10.77.53.53
check "allow list" eval 'CTL allow list | grep -qx "10.77.53.0/24"'
check "allow del of an entry not listed fails" fails allow del 10.77.53.0/25
CTL allow del 10.77.53.0/24 >/dev/null
syn 10.77.53.53 23
check "after allow del, telnet blocks it again" has status '^10\.77\.53\.53 +BLOCKED'
CTL port del tcp/22 >/dev/null; CTL port del udp/1900 >/dev/null; CTL port del tcp/2323 dev pr0 >/dev/null


echo "== bare addresses at /32 (unblock, clear)"
reset; attach
CTL block 10.77.79.1 >/dev/null
check "unblock ADDR at /32" eval 'CTL unblock 10.77.79.1 | grep -q "for 10.77.79.1\."'
check "clear ADDR at /32" eval 'CTL clear 10.77.79.1 | grep -q "^Cleared 10.77.79.1:"'

echo "== port voting: an offender's history votes"
reset; attach
CTL set mode block >/dev/null
votes() { CTL votes export | awk -v p="$1" '$1 == p { print $2 }' | xargs printf '%d'; }
vstat() { CTL stats | awk -v t="$1" 'index($0, t) { print $NF }'; }
specs=(proto=tcp,tcpflags=2,src=10.77.80.1,dst=10.66.0.2,dport=22 proto=tcp,tcpflags=2,src=10.77.80.1,dst=10.66.0.2,dport=443
       proto=udp,src=10.77.80.1,dst=10.66.0.2,dport=443)
for p in $(seq 48001 48010); do specs+=(proto=tcp,tcpflags=2,src=10.77.80.1,dst=10.66.0.2,dport=$p); done
send "${specs[@]}"
check "the scanner crossed the threshold (2+1+1+8 = 12 at tcp/48008)" has status '^10\.77\.80\.1 +BLOCKED +12 '
n=0; for p in $(seq 48001 48010); do n=$(( n + $(votes tcp/$p) )); done
check "its 8 history ports and the 2 it tried while blocked got one vote each ($n)" [ $n -eq 10 ]
check "tcp/22, tcp/443 and udp/443 got no votes" [ "$(( $(votes tcp/22) + $(votes tcp/443) + $(votes udp/443) ))" -eq 0 ]
check "stats: 10 votes, 1 review" eval '[ "$(vstat "port votes cast")" -eq 10 ] && [ "$(vstat "history reviews")" -eq 1 ]'
check "history lists its contacts" eval 'CTL history 10.77.80.1 | grep -qE "^10\.77\.80\.1 +10\.77\.80\.1 +tcp/48001 "'
send proto=tcp,tcpflags=2,src=10.77.80.1,dst=10.66.0.2,dport=48009 proto=tcp,tcpflags=2,src=10.77.80.1,dst=10.66.0.2,dport=48010
check "one vote per address, port and day" eval '[ "$(votes tcp/48009)" -eq 1 ] && [ "$(votes tcp/48010)" -eq 1 ]'
specs=(); for p in $(seq 48001 48012); do specs+=(proto=tcp,tcpflags=2,src=10.77.81.1,dst=10.66.0.2,dport=$p); done
send "${specs[@]}"
check "a second offender: 2 votes for the same ports" eval '[ "$(votes tcp/48001)" -eq 2 ] && [ "$(votes tcp/48010)" -eq 2 ]'
check "votes ranks them" eval 'CTL votes | grep -qE "^tcp/4800[0-9] +2 +\+0"'
check "clear removes the history" eval 'CTL clear 10.77.80.1 | grep -q "and [0-9]* history entries" && CTL history 10.77.80.1 | grep -qx "(none)"'

echo "== port voting: the bonus"
printf '# seeded\ntcp/48500 32\nudp/48501 8\n' | CTL votes import - >/dev/null
check "votes import" eval '[ "$(votes tcp/48500)" -eq 32 ] && [ "$(votes udp/48501)" -eq 8 ]'
check "32 votes: +3, 8 votes: +1" eval 'CTL votes | grep -qE "^tcp/48500 +32 +\+3" && CTL votes | grep -qE "^udp/48501 +8 +\+1"'
syn 10.77.82.1 48500
check "a contact to a highly voted port weighs 1 + 3" has status '^10\.77\.82\.1 +TRACKING +4 '
send proto=udp,src=10.77.82.2,dst=10.66.0.2,dport=48501
check "8 votes: 1 + 1" has status '^10\.77\.82\.2 +TRACKING +2 '
syn 10.77.82.3 48502
check "no votes: 1" has status '^10\.77\.82\.3 +TRACKING +1 '
CTL set vote-cap 1 >/dev/null; syn 10.77.83.1 48500
check "vote-cap 1: 1 + 1" has status '^10\.77\.83\.1 +TRACKING +2 '
CTL set vote-cap 0 >/dev/null; syn 10.77.83.2 48500
check "vote-cap 0: no bonus" has status '^10\.77\.83\.2 +TRACKING +1 '
CTL set vote-cap 3 >/dev/null; CTL set vote-start 64 >/dev/null; syn 10.77.83.3 48500
check "vote-start 64: 32 votes give nothing" has status '^10\.77\.83\.3 +TRACKING +1 '
CTL set vote-start 8 >/dev/null
check "config shows the vote settings" eval 'CTL config | grep -q "votes for +1 (vote-start) = 8" && CTL config | grep -q "largest bonus (vote-cap) = 3"'
check "set vote-days 15 refused" fails set vote-days 15
check "set vote-cap 9 refused" fails set vote-cap 9
check "stats: bonus points (3 + 1 + 1)" [ "$(vstat "bonus points added")" -eq 5 ]

echo "== port voting: exclusions"
CTL vote exclude add tcp/48500 >/dev/null
syn 10.77.84.1 48500
check "vote exclude add: no bonus" has status '^10\.77\.84\.1 +TRACKING +1 '
check "  votes marks it excluded" eval 'CTL votes | grep -qE "^tcp/48500 +32 +- +excluded"'
check "  vote exclude list" eval 'CTL vote exclude list | grep -q "tcp/48500 on all"'
check "  port list shows it" eval 'CTL port list | grep -qE "^all +tcp/48500 +- +no +excluded"'
CTL port add tcp/48500 2 >/dev/null
check "  port add keeps the exclusion" eval 'CTL port list | grep -qE "^all +tcp/48500 +2 +no +excluded"'
CTL port del tcp/48500 >/dev/null
check "  port del keeps the exclusion" eval 'CTL port list | grep -qE "^all +tcp/48500 +- +no +excluded"'
CTL vote exclude del tcp/48500 >/dev/null
syn 10.77.84.2 48500
check "vote exclude del: the bonus is back" has status '^10\.77\.84\.2 +TRACKING +4 '
check "vote exclude del of a port not excluded fails" fails vote exclude del tcp/48500
CTL port add tcp/48500 0 >/dev/null
check "weight 0 counts as excluded" eval 'CTL votes | grep -qE "^tcp/48500 +32 +- +excluded"'
CTL port del tcp/48500 >/dev/null

echo "== port voting: generated port lists"
GD=/tmp/bpfc-portscan-gen-$$
$GEN -i pr0 -o $GD --served tcp/48600,udp/48610-48612 --no-vote tcp/48601 --instant tcp/48602 --history 8 --threshold 30 >/dev/null
check "generator wrote both programs" eval '[ -f $GD/pr0/ingress/30.bpfc ] && [ -f $GD/pr0/egress/30.bpfc ]'
reset; attach $GD/pr0/ingress/30.bpfc
CTL set mode block >/dev/null
send proto=tcp,tcpflags=2,src=10.77.85.1,dst=10.66.0.2,dport=48600 proto=udp,src=10.77.85.1,dst=10.66.0.2,dport=48611 \
     proto=tcp,tcpflags=2,src=10.77.85.1,dst=10.66.0.2,dport=48601 proto=tcp,tcpflags=2,src=10.77.85.1,dst=10.66.0.2,dport=48602
check "served ports are not scored, --no-vote is, --instant blocks (score 1 + 3)" has status '^10\.77\.85\.1 +BLOCKED +4 '
check "--threshold 30 is the default (written at the first packet)" eval 'CTL config | grep -q "threshold (distinct services/window) = 30"'
check "only the instant port voted" eval '[ "$(votes tcp/48602)" -eq 1 ] && [ "$(( $(votes tcp/48600) + $(votes udp/48611) + $(votes tcp/48601) ))" -eq 0 ]'
send proto=tcp,tcpflags=2,src=10.77.85.1,dst=10.66.0.2,dport=48600 proto=tcp,tcpflags=2,src=10.77.85.1,dst=10.66.0.2,dport=48603
check "while blocked: a served port does not vote, another does" eval '[ "$(votes tcp/48600)" -eq 0 ] && [ "$(votes tcp/48603)" -eq 1 ]'
check "generator: served and instant together refused" eval '! $GEN -i pr0 -o - --served tcp/48700 --instant tcp/48690-48710 2>/dev/null'
check "generator: --history 12 refused" eval '! $GEN -i pr0 -o - --history 12 2>/dev/null'
check "generator: icmp refused" eval '! $GEN -i pr0 -o - --served icmp/1 2>/dev/null'
rm -rf "${GD:?}"

echo "== port voting: monitor mode and prefixes"
reset; attach
CTL set prefix 24 >/dev/null
specs=(); for i in $(seq 1 12); do specs+=(proto=tcp,tcpflags=2,src=10.77.90.$i,dst=10.66.0.2,dport=$((49000 + i))); done
send "${specs[@]}"
check "monitor: a spread scan over a /24 becomes SUSPECT" has status '^10\.77\.90\.0/24 +SUSPECT +12 '
n=0; for i in $(seq 1 12); do n=$(( n + $(votes tcp/$((49000 + i))) )); done
check "  each address of the /24 voted for its port ($n)" [ $n -eq 12 ]
check "  history keeps the addresses" eval 'CTL history 10.77.90.0/24 | grep -qE "^10\.77\.90\.0/24 +10\.77\.90\.7 +tcp/49007 "'
syn 10.77.90.200 49100
check "  a later contact of the offender votes (monitor mode)" [ "$(votes tcp/49100)" -eq 1 ]
check "  nothing was dropped" [ "$(passed 10.77.90.200)" -eq 1 ]

echo "== port voting: export and reset"
check "votes export" eval 'CTL votes export | grep -qx "tcp/49100 1"'
check "votes reset" eval 'CTL votes reset | grep -q "Deleted" && [ -z "$(CTL votes export)" ]'


R $BPFC -i pr0 -c
tests_exit
