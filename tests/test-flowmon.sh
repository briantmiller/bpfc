#!/bin/bash
#
# The flow monitor (programs/flowmon): its TC program on both hooks of lo, in a
# new network and mount namespace, and bpfc-flows reading the maps.
#
#   bash tests/test-flowmon.sh
#
# Crafted TCP segments (tests/flowmon-send.py) check the retransmission and loss
# classification: one flow per case, so the cases do not disturb each other.
# On lo every packet passes egress and then ingress, both on ifindex 1.
#
# Encapsulation (tests/flowmon-encap-send.py): frames sent through a packet
# socket on lo carry an inner TCP segment behind each kind of layer (and
# combinations); the flow must be the inner one, with the expected ENCAP.

cd "$(dirname "$0")/.." || exit 1
source tests/lib.sh
require_root flowmon
require_cmds flowmon python3 unshare mount
TOP=$PWD
BPFC=$TOP/bpfc
[ -x "$BPFC" ] || { test_fail "flowmon (bpfc not built: make)"; tests_exit; }

if [ -z "${FLOWMON_TEST_NS:-}" ]; then
	rm -f "$TESTS_FAILED_FILE"
	FLOWMON_TEST_NS=1 exec unshare --net --mount bash "$0" "$@"
fi

T=$(mktemp -d /tmp/bpfc-flowmon.XXXXXX)
trap 'umount "$T/bpf" 2>/dev/null; rm -rf "$T"; rm -f "$TESTS_FAILED_FILE"' EXIT
SH="$TOP/programs/flowmon/share"
SETUP="$TOP/programs/flowmon/bpfc-flowmon-setup"
FLOWS=$TOP/programs/flowmon/bpfc-flows
SEND="python3 $TOP/tests/flowmon-send.py"
ENCSEND="python3 $TOP/tests/flowmon-encap-send.py"
INC=$TOP/programs/flowmon/include

python3 "$TOP/tests/flowmon-send.py" --lo-up || { test_fail "flowmon (cannot bring lo up)"; tests_exit; }
mkdir -p "$T/bpf" && mount -t bpf bpf "$T/bpf" || { test_fail "flowmon (cannot mount bpffs)"; tests_exit; }

for d in ingress egress; do
	check "flowmon $d program loads on lo" eval '"$BPFC" -m "$T/bpf" -L "$INC" -i lo -d $d -p 10 -f "$SH/flowmon.bpfc" >"$T/$d.log" 2>&1'
done
check "flowmon egress uses the egress maps" test -e "$T/bpf/FM_TSEQ_E"
check "flowmon map sizes follow FM_FLOWS"       eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s FM_FLOWS=64 -f "$SH/flowmon.bpfc" 2>&1 | grep -q "FM_LAST'"'"' is pinned with 10000 entries, declared with 64" && "$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s FM_FLOWS=64 -f "$SH/flowmon.bpfc" 2>&1 | grep -q "FM_TSEQ_I'"'"' is pinned with 20000 entries, declared with 128"'
check "flowmon uses 18 maps per hook" eval '[ "$(ls "$T/bpf" | grep -c "^FM_.*_I$")" -eq 12 ] && [ "$(ls "$T/bpf" | grep -c "^FM_[A-Z]*$")" -eq 6 ]'
check "flowmon without decapsulation verifies"  eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s FM_DECAP=0 -f "$SH/flowmon.bpfc" >/dev/null 2>&1'
check "flowmon at the deepest walk verifies"    eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s ENCAP_DEPTH=12 -f "$SH/flowmon.bpfc" >/dev/null 2>&1'
check "flowmon on a PPP device verifies"        eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -s HOOK=ingress -s L3OFF=0 -s IFTYPE=512 -s IFKIND=ppp -f "$SH/flowmon.bpfc" >/dev/null 2>&1'
for f in flowmon flowmon-dns; do
	for d in ingress egress; do
		check "$f $d compiles without warnings" eval '! "$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -d '$d' -f "$SH/'$f'.bpfc" 2>&1 | grep -i warning'
	done
done

# bpfc-flowmon-setup (with dash, as on a small system): the files it writes
# into interfaces.d, their settings, and what it refuses or reports.
C=$T/cfg
setup() { dash "$SETUP" --config-dir "$C" --no-reload "$@"; }
v_ok() { "$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -d "$2" -f "$C/$1" >"$T/v.log" 2>&1 || { sed 's/^/    /' "$T/v.log"; return 1; }; }
check "setup: install writes flowmon and flowmon-dns for both hooks" eval 'setup install >"$T/s.log" 2>&1 &&
	for f in ingress/10 egress/10 ingress/20 egress/20; do test -f "$C/%all%/$f.bpfc" || exit 1; done'
check "setup: the files include the programs"      eval 'grep -qx "include $SH/flowmon.bpfc;" "$C/%all%/ingress/10.bpfc" && grep -qx "include $SH/flowmon-dns.bpfc;" "$C/%all%/egress/20.bpfc"'
for f in ingress/10 egress/10 ingress/20 egress/20; do
	check "setup: %all%/$f.bpfc verifies"          v_ok "%all%/$f.bpfc" "${f%/*}"
done
check "setup: settings go to the program they belong to" eval 'setup install --set FM_FLOWS=64 --set DNS_MATCH=0 --set ENCAP_DEPTH=6 >/dev/null 2>&1 &&
	grep -qx "const FM_FLOWS 64;" "$C/%all%/ingress/10.bpfc" && ! grep -q DNS_MATCH "$C/%all%/ingress/10.bpfc" &&
	grep -qx "const DNS_MATCH 0;" "$C/%all%/egress/20.bpfc" && ! grep -q FM_FLOWS "$C/%all%/egress/20.bpfc" &&
	grep -qx "const ENCAP_DEPTH 6;" "$C/%all%/ingress/10.bpfc" && grep -qx "const ENCAP_DEPTH 6;" "$C/%all%/ingress/20.bpfc"'
check "setup: a setting reaches the program"       eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -d ingress -f "$C/%all%/ingress/10.bpfc" 2>&1 | grep -q "FM_LAST'"'"' is pinned with 10000 entries, declared with 64"'
check "setup: settings kept by a later install"    eval 'setup install >/dev/null 2>&1 && grep -qx "const FM_FLOWS 64;" "$C/%all%/egress/10.bpfc"'
check "setup: --unset and --reset"                 eval 'setup install --unset FM_FLOWS >/dev/null 2>&1 && ! grep -q FM_FLOWS "$C/%all%/egress/10.bpfc" && grep -q ENCAP_DEPTH "$C/%all%/egress/10.bpfc" &&
	setup install --reset >/dev/null 2>&1 && ! grep -q "^const" "$C/%all%/egress/10.bpfc" "$C/%all%/ingress/20.bpfc"'
check "setup: a bad setting is refused"            eval '! setup install --set "FM_FLOWS=1;drop" >/dev/null 2>&1 && ! setup install --set fm=1 >/dev/null 2>&1 && ! grep -q drop "$C/%all%/ingress/10.bpfc"'
check "setup: an unknown setting is a warning"     eval 'setup install --set ZZ_X=1 2>&1 | grep -q "ZZ_X is not a flowmon setting" && setup install --reset >/dev/null 2>&1'
check "setup: --dry-run changes nothing"           eval 'cp -a "$C" "$T/cfg0" && setup install eth9 --set FM_FLOWS=5 --dry-run | grep -q "would write $C/eth9/ingress/10.bpfc" && diff -r "$C" "$T/cfg0" >/dev/null'
mkdir -p "$C/eth1/ingress" "$C/eth2/egress"
echo "match ip; pass" > "$C/eth1/ingress/10.bpfc"; : > "$C/eth2/egress/20.bpfc"
check "setup: reports programs that take precedence" eval 'setup install 2>&1 | grep -q "eth1/ingress/10.bpfc runs instead of flowmon there" && setup status 2>&1 | grep -q "eth2/egress/20.bpfc is empty: no program at 20 there"'
check "setup: another program at the index is refused" eval '! setup install eth1 >"$T/s.log" 2>&1 && grep -q "eth1/ingress/10.bpfc is another program at index 10" "$T/s.log" && grep -qx "match ip; pass" "$C/eth1/ingress/10.bpfc"'
check "setup: --force sets it aside, remove puts it back" eval 'setup install eth1 --force --no-dns >/dev/null 2>&1 &&
	grep -q "^# Managed by bpfc-flowmon-setup" "$C/eth1/ingress/10.bpfc" && test -f "$C/eth1/ingress/.10.bpfc.replaced" &&
	setup remove eth1 >/dev/null 2>&1 && grep -qx "match ip; pass" "$C/eth1/ingress/10.bpfc" && ! test -e "$C/eth1/egress"'
check "setup: --index, and --no-dns removes flowmon-dns" eval 'setup install eth3 --index 50 >/dev/null 2>&1 && test -f "$C/eth3/ingress/50.bpfc" && test -f "$C/eth3/egress/60.bpfc" &&
	setup install eth3 --index 50 --no-dns >/dev/null 2>&1 && ! test -e "$C/eth3/egress/60.bpfc" && test -f "$C/eth3/egress/50.bpfc"'
check "setup: %kind% target"                       eval 'setup install %vlan% --no-dns >/dev/null 2>&1 && v_ok "%vlan%/egress/10.bpfc" egress'
check "setup: status lists targets and settings"   eval 'setup install eth3 --index 50 --no-dns --set FM_FLOWS=99 >/dev/null 2>&1 && setup status > "$T/st" 2>/dev/null &&
	grep -q "%all% *ingress *10 *flowmon " "$T/st" && grep -q "eth3 *egress *50 *flowmon *FM_FLOWS=99" "$T/st"'
check "setup: remove TARGET leaves the others"     eval 'setup remove eth3 >/dev/null 2>&1 && ! test -e "$C/eth3" && test -f "$C/%all%/ingress/10.bpfc"'
check "setup: remove without target removes them all" eval 'setup remove >/dev/null 2>&1 && ! test -e "$C/%all%" && ! test -e "$C/%vlan%" && test -f "$C/eth1/ingress/10.bpfc" && test -f "$C/eth2/egress/20.bpfc" &&
	setup remove | grep -q "nothing to remove"'
check "setup: bad arguments"                       eval '! setup install ../x >/dev/null 2>&1 && ! setup install --index x >/dev/null 2>&1 && ! setup >/dev/null 2>&1 && ! setup status eth0 >/dev/null 2>&1 && setup --help | grep -q "Usage: bpfc-flowmon-setup"'

flows() { BPFC_BIN=$BPFC "$FLOWS" -m "$T/bpf" --state "$T/state" --active 0 "$@"; }
# field <flow src> <sport> <field>: the field of that flow in --json output
field() {
	python3 -c 'import json, sys
for r in json.load(open(sys.argv[1])):
    if r["src"] == sys.argv[2] and r["sport"] == int(sys.argv[3]):
        print("null" if r[sys.argv[4]] is None else r[sys.argv[4]]); break
else: print("missing")' "$T/out.json" "$1" "$2" "$3"
}
is() { local v; v=$(field "$1" "$2" "$3"); [ "$v" = "$4" ] || { echo "  $3 of $1:$2 is $v, expected $4"; return 1; }; }

flows --json >/dev/null      # first sample

A=127.0.0.1
# 1: in order, then a duplicate of seen data: one retransmission downstream
$SEND 127.0.0.11 1001 $A 80 1000 100 1100 100 1100 100
# 2: a hole of 100 bytes never filled: upstream loss
$SEND 127.0.0.12 1002 $A 80 1000 100 1200 100 1300 100
# 3: a hole filled 2 ms later (reordering): no loss, no retransmission
$SEND 127.0.0.13 1003 $A 80 1000 100 1200 100 1100 100
# 4: a hole filled 60 ms later: retransmission repairing upstream loss
$SEND 127.0.0.14 1004 $A 80 1000 100 1200 100 +60 1100 100
# 5: sequence numbers wrapping past 2^32, in order
$SEND 127.0.0.15 1005 $A 80 0xffffff00 0x80 0xffffff80 0x100 0x80 0x80
# 6: the reverse direction is counted apart
$SEND 127.0.0.16 1006 $A 80 5000 100
$SEND $A 80 127.0.0.16 1006 9000 50 9000 50
sleep 0.2
flows --json > "$T/out.json"
check "flowmon --json is valid JSON"            python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$T/out.json"
check "flowmon counts packets on both hooks"     eval '[ "$(field 127.0.0.11 1001 packets_in)" -ge 3 ] && [ "$(field 127.0.0.11 1001 packets_in)" = "$(field 127.0.0.11 1001 packets_out)" ]'
check "flowmon payload bytes per direction"     is 127.0.0.11 1001 tcp_fwd_data_bytes 300
check "flowmon duplicate is a retransmission"   eval 'is 127.0.0.11 1001 tcp_fwd_retrans_pkts 1 && is 127.0.0.11 1001 tcp_fwd_loss_events 0'
check "flowmon retransmission percentage"       is 127.0.0.11 1001 tcp_fwd_retrans_pct 33.33
check "flowmon hole is upstream loss"           eval 'is 127.0.0.12 1002 tcp_fwd_loss_events 1 && is 127.0.0.12 1002 tcp_fwd_loss_bytes 100 && is 127.0.0.12 1002 tcp_fwd_retrans_pkts 0'
check "flowmon loss percentage"                 is 127.0.0.12 1002 tcp_fwd_loss_pct 25.0
check "flowmon reordering is not loss"          eval 'is 127.0.0.13 1003 tcp_fwd_loss_events 0 && is 127.0.0.13 1003 tcp_fwd_loss_bytes 0 && is 127.0.0.13 1003 tcp_fwd_retrans_pkts 0'
check "flowmon late fill is a retransmission"   eval 'is 127.0.0.14 1004 tcp_fwd_retrans_pkts 1 && is 127.0.0.14 1004 tcp_fwd_loss_bytes 100'
check "flowmon sequence wraparound"             eval 'is 127.0.0.15 1005 tcp_fwd_retrans_pkts 0 && is 127.0.0.15 1005 tcp_fwd_loss_events 0 && is 127.0.0.15 1005 tcp_fwd_data_bytes 512'
check "flowmon reverse direction apart"         eval 'is 127.0.0.16 1006 tcp_rev_retrans_pkts 1 && is 127.0.0.16 1006 tcp_fwd_retrans_pkts 0 && is 127.0.0.16 1006 tcp_rev_data_bytes 100'

# Second sample of the same flows: rates and current percentages
$SEND 127.0.0.11 1001 $A 80 1200 100 1200 100
flows --json > "$T/out.json"
check "flowmon rates since the previous sample" eval '[ "$(field 127.0.0.11 1001 sample_seconds)" != null ] && [ "$(field 127.0.0.11 1001 bps_in)" -gt 0 ]'
check "flowmon current retransmissions"         eval 'is 127.0.0.11 1001 tcp_fwd_retrans_pkts_now 1 && is 127.0.0.11 1001 tcp_fwd_retrans_pct_now 50.0 && is 127.0.0.11 1001 tcp_retrans_pkts 2'

check "flowmon --csv header matches --json"     eval '[ "$(flows --csv | head -1)" = "$(python3 -c "import json,sys; print(\",\".join(json.load(open(sys.argv[1]))[0]))" "$T/out.json")" ]'
check "flowmon --csv has a line per flow"       eval '[ $(( $(flows --csv | wc -l) - 1 )) -eq $(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$T/out.json") ]'
check "flowmon table filter and sort"           eval 'flows -t --filter src=127.0.0.0/24 --filter min-retrans=1 --sort retrans > "$T/table" && grep -q "^127.0.0.11 " "$T/table" && ! grep -q "^127.0.0.13 " "$T/table" && grep -q "^Flows: " "$T/table"'
check "flowmon bad filter is refused"           eval '! flows --filter nosuch=1 >/dev/null 2>&1'

# Encapsulations: every case's inner flow, with its layers.
$ENCSEND send || test_fail "flowmon (cannot send encapsulated frames)"
O=192.0.2.1
# The same inner 5-tuple in GRE twice (a duplicate: one retransmission) and
# plain: two flows. A GRE packet carrying IPX, and a fragment of a GRE packet,
# are the outer flow (protocol 47, no layers).
python3 - "$TOP/tests" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import importlib.util, socket, struct
spec = importlib.util.spec_from_file_location('es', sys.argv[1] + '/flowmon-encap-send.py')
es = importlib.util.module_from_spec(spec); sys.argv = ['x', 'list']
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()): spec.loader.exec_module(es)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('lo', 0))
inner = es.tcp_seg('10.78.0.1', 5001, '10.78.0.254', 80, 1000, 100)
O1, O2 = es.OUT1, es.OUT2
s.send(es.eth(0x0800, es.ip4(O1, O2, 47, es.gre(0x0800, inner))))
s.send(es.eth(0x0800, es.ip4(O1, O2, 47, es.gre(0x0800, inner))))
s.send(es.eth(0x0800, inner))
s.send(es.eth(0x0800, es.ip4('192.0.2.11', O2, 47, es.gre(0x8137, b'ipx' * 20))))
s.send(es.eth(0x0800, es.ip4('192.0.2.12', O2, 47, es.gre(0x0800, inner), frag=0x2000)))
# 9 or more headers to the inner IPv4 (ENCAP_DEPTH is 8; an offloaded outer
# tag takes no step): the VXLAN packet is the flow
inner2 = es.tcp_seg('10.79.0.1', 5002, '10.79.0.254', 80, 1000, 100)
vx = struct.pack('!II', 0x08000000, 1 << 8) + es.eth(0x8100, es.tag(0x8847, 3, es.mpls([5], b'\0' * 4 + es.eth(0x0800, inner2))))
s.send(es.eth(0x8100, es.tag(0x8864, 7, es.pppoe(b'\x00\x21' + es.ip4('192.0.2.13', O2, 17, es.udp(5555, 4789, vx))))))
PY
sleep 0.2
flows --json --active 0 > "$T/out.json"
# enc <src> <sport>: the encap of that flow (several: one per line)
enc() {
	python3 -c 'import json, sys
for r in json.load(open(sys.argv[1])):
    if r["src"] == sys.argv[2] and r["sport"] == int(sys.argv[3]): print(r["encap"] or "-")' "$T/out.json" "$1" "$2"
}
while read -r name src sport want; do
	check "flowmon encap $name ($want)" eval 'got=$(enc '"$src $sport"'); [ "$got" = "'"$want"'" ] || { echo "  got: ${got:-no flow}"; false; }'
done < <($ENCSEND list)
check "flowmon encap counts both hooks"         eval '[ "$(field 10.77.11.1 4011 packets_in)" = 1 ] && [ "$(field 10.77.11.1 4011 packets_out)" = 1 ]'
check "flowmon encap inner ports and protocol"  eval 'is 10.77.31.1 4031 protocol TCP && is 10.77.31.1 4031 dport 80 && is 10.77.31.1 4031 dst 10.77.0.254'
check "flowmon encap outer L2 kept"             eval 'is 10.77.7.1 4007 ingress_ethertype 34916 && is 10.77.7.1 4007 ingress_vlan 100'
check "flowmon same flow plain and in GRE apart" eval '[ "$(enc 10.78.0.1 5001 | sort | tr "\n" " ")" = "- gre " ]'
check "flowmon TCP tracking inside GRE"         eval 'python3 -c "import json,sys
r=[r for r in json.load(open(sys.argv[1])) if r[\"src\"]==\"10.78.0.1\" and r[\"encap\"]==\"gre\"][0]
sys.exit(not (r[\"tcp_fwd_retrans_pkts\"]==1 and r[\"tcp_fwd_data_bytes\"]==200))" "$T/out.json"'
check "flowmon unknown GRE payload is the outer flow" eval 'python3 -c "import json,sys
sys.exit(not any(r[\"src\"]==\"192.0.2.11\" and r[\"protocol_number\"]==47 and r[\"encap\"]==\"\" for r in json.load(open(sys.argv[1]))))" "$T/out.json"'
check "flowmon outer fragment is the outer flow" eval 'python3 -c "import json,sys
sys.exit(not any(r[\"src\"]==\"192.0.2.12\" and r[\"protocol_number\"]==47 for r in json.load(open(sys.argv[1]))))" "$T/out.json"'
check "flowmon walk deeper than ENCAP_DEPTH: the outer flow" eval 'python3 -c "import json,sys
sys.exit(not any(r[\"src\"]==\"192.0.2.13\" and r[\"dport\"]==4789 and r[\"encap\"]==\"vlan/pppoe\" for r in json.load(open(sys.argv[1]))) or any(r[\"src\"]==\"10.79.0.1\" for r in json.load(open(sys.argv[1]))))" "$T/out.json"'
check "flowmon ENCAP column and filter"         eval 'flows --filter encap=pppoe --filter src=10.77.0.0/16 > "$T/table" && grep -q " ENCAP " "$T/table" && grep -q "vlan/pppoe/gre/mpls" "$T/table" && ! grep -q " vxlan " "$T/table"'
check "flowmon encap=none filter"               eval 'flows --json --filter encap=none --filter src=10.77.0.0/16 | grep -q "\"src\": \"10.77.1.1\"" && ! flows --json --filter encap=none --filter src=10.77.0.0/16 | grep -q "10.77.2.1"'

# One flow per ping (requests and replies, keyed by the identifier) and per
# TCP connection whatever the DSCP each way; PORT/TYPE and DSCP show both
# directions; interface= and address= filters.
python3 - "$TOP/tests" <<'PY'
import sys, importlib.util, io, contextlib, socket
spec = importlib.util.spec_from_file_location('es', sys.argv[1] + '/flowmon-encap-send.py')
es = importlib.util.module_from_spec(spec); sys.argv = ['x', 'list']
with contextlib.redirect_stdout(io.StringIO()): spec.loader.exec_module(es)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('lo', 0))
A, B = '10.90.0.1', '10.90.1.1'
for seq in (1, 2):
    s.send(es.eth(0x0800, es.icmp(A, B, 8, 77, seq)))
    s.send(es.eth(0x0800, es.icmp(B, A, 0, 77, seq, tos=0x20)))
s.send(es.eth(0x0800, es.icmp(A, B, 8, 78)))
s.send(es.eth(0x0800, es.tcp_seg(A, 5555, B, 80, 1, 10, tos=0xb8)))
s.send(es.eth(0x0800, es.tcp_seg(B, 80, A, 5555, 1, 10)))
s.send(es.eth(0x0800, es.tcp_seg(A, 5555, B, 80, 11, 10, tos=0xb8)))
PY
sleep 0.2
flows --json --filter address=10.90.0.0/16 > "$T/dir.json"
jq_() { python3 -c "import json,sys
r=[r for r in json.load(open(sys.argv[1])) if $1]
sys.exit(not ($2))" "$T/dir.json"; }
check "flowmon ping request and reply: one flow"  jq_ 'r["protocol"]=="ICMP" and r["icmp_id"]==77' 'len(r)==1 and r[0]["icmp_type"]==8 and r[0]["rev_icmp_type"]==0 and r[0]["packets_in"]==4'
check "flowmon two pings: two flows"              jq_ 'r["protocol"]=="ICMP"' 'len(r)==2'
check "flowmon ping without reply: no rev fields" jq_ 'r["protocol"]=="ICMP" and r["icmp_id"]==78' 'len(r)==1 and r[0]["rev_icmp_type"] is None and r[0]["rev_dscp"] is None'
check "flowmon DSCP each way: one flow"           jq_ 'r["protocol"]=="TCP"' 'len(r)==1 and r[0]["dscp"]==46 and r[0]["rev_dscp"]==0 and r[0]["packets_in"]==3'
check "flowmon ICMP DSCP each way"                jq_ 'r["icmp_id"]==77' 'r[0]["dscp"]==0 and r[0]["rev_dscp"]==8'
check "flowmon PORT/TYPE and DSCP columns"        eval 'flows --filter address=10.90.0.0/16 > "$T/dirt" && grep -q " PORT/TYPE " "$T/dirt" && ! grep -q " SPORT " "$T/dirt" && grep -q "5555/80 *EF/0 " "$T/dirt" && grep -q " 8/0 *0/CS1 " "$T/dirt"'
check "flowmon dscp and icmp filters: either way" eval 'flows --json --filter address=10.90.0.1 --filter dscp=cs1 | grep -q "\"icmp_id\": 77" && flows --json --filter address=10.90.0.1 --filter icmp=0 | grep -q "\"icmp_id\": 77" && ! flows --json --filter address=10.90.0.1 --filter icmp=0 | grep -q "\"icmp_id\": 78"'
check "flowmon address filter: /32 by default"    eval '[ "$(flows --json --filter address=10.90.1.1 | grep -c "\"flow_key\"")" -eq 3 ] && [ "$(flows --json --filter address=10.90.1 2>&1 | grep -c "\"flow_key\"")" -eq 0 ]'
check "flowmon two address filters: between subnets" eval '[ "$(flows --json --filter address=10.90.0.0/24 --filter address=10.90.1.0/24 | grep -c "\"flow_key\"")" -eq 3 ] && [ "$(flows --json --filter address=10.90.0.0/24 --filter address=10.77.0.0/16 | grep -c "\"flow_key\"")" -eq 0 ]'
check "flowmon bad address filter is refused"     eval '! flows --filter address=10.90.0.0/33 >/dev/null 2>&1 && ! flows --filter address=foo >/dev/null 2>&1'
n90() { flows --json --filter address=10.90.0.0/16 --filter "interface=$1" | grep -c '"flow_key"'; }
check "flowmon interface filter: exact name"      eval '[ "$(n90 lo)" -eq 3 ] && [ "$(n90 l)" -eq 0 ] && [ "$(n90 LO)" -eq 3 ]'
check "flowmon interface filter: wildcards"       eval '[ "$(n90 "l*")" -eq 3 ] && [ "$(n90 "l?")" -eq 3 ] && [ "$(n90 "eth0*")" -eq 0 ] && [ "$(n90 "lo?")" -eq 0 ] && [ "$(n90 "[l]o")" -eq 0 ]'
check "flowmon interface filter: ifindex"         eval '[ "$(n90 1)" -eq 3 ] && [ "$(n90 2)" -eq 0 ]'

# DNS names: flowmon-dns (20.bpfc) on both hooks, then the queries and
# responses of tests/flowmon-dns-send.py, then flows to the answered addresses.
DNSSEND="python3 $TOP/tests/flowmon-dns-send.py"
check "flowmon names: no DNS maps, --dns warns"  eval 'flows --dns 2>&1 >/dev/null | grep -q "flowmon-dns (20.bpfc) is not loaded"'
check "flowmon names: JSON names null without DNS" eval 'flows --json | grep -q "\"dst_name\": null"'
for d in ingress egress; do
	check "flowmon-dns $d program loads on lo" eval '"$BPFC" -m "$T/bpf" -L "$INC" -i lo -d $d -p 20 -f "$SH/flowmon-dns.bpfc" >"$T/dns-$d.log" 2>&1'
done
check "flowmon-dns without query matching verifies" eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s DNS_MATCH=0 -f "$SH/flowmon-dns.bpfc" >/dev/null 2>&1'
check "flowmon-dns at the deepest walk verifies"    eval '"$BPFC" -L "$INC" -m "$T/bpf" -T -i lo -s ENCAP_DEPTH=12 -f "$SH/flowmon-dns.bpfc" >/dev/null 2>&1'
$DNSSEND dns; $DNSSEND flows
sleep 0.2
flows --json > "$T/dns.json"
name() {        # name <dst> <field>: that field of the flow from 10.80.0.1 to dst
	python3 -c 'import json, sys
for r in json.load(open(sys.argv[1])):
    if r["src"] == "10.80.0.1" and r["dst"] == sys.argv[2] and r["dport"] == 443: print(r[sys.argv[3]])' "$T/dns.json" "$1" "$2"
}
isname() { local v; v=$(name "$1" "$2"); [ "$v" = "$3" ] || { echo "  $2 of $1 is '$v', expected '$3'"; return 1; }; }
check "flowmon-dns A record"                    isname 10.81.0.1 dst_name www.example.com
check "flowmon-dns no canonical name: null"      isname 10.81.0.1 dst_cname None
check "flowmon-dns CNAME: name asked for"        eval 'isname 10.81.0.2 dst_name www.cdn-test.org && isname 10.81.0.3 dst_name www.cdn-test.org'
check "flowmon-dns CNAME: canonical name"        eval 'isname 10.81.0.2 dst_cname e1.cdnnet.net && isname 10.81.0.3 dst_cname e1.cdnnet.net'
check "flowmon-dns compressed CNAME target"      eval 'isname 10.81.0.6 dst_name img.cdn-test.org && isname 10.81.0.6 dst_cname e2.cdn-test.org'
check "flowmon-dns over TCP"                     isname 10.81.0.4 dst_name tcp.example.net
check "flowmon-dns inside GRE"                   isname 10.81.0.5 dst_name gre.example.com
check "flowmon-dns response without query ignored" isname 10.81.0.9 dst_name None
check "flowmon-dns long name cut at 128 bytes"   eval 'v=$(name 10.81.0.7 dst_name); case $v in l00x*) [ ${#v} -le 128 ];; *) false;; esac'
check "flowmon-dns source names (the server side)" eval 'python3 -c "import json,sys
sys.exit(not any(r[\"src\"]==\"10.80.0.1\" and r[\"src_name\"] is None for r in json.load(open(sys.argv[1]))))" "$T/dns.json"'
check "flowmon-dns --dns shows names"           eval 'flows --dns --filter src=10.80.0.1 > "$T/dnst" && grep -q "www.example.com" "$T/dnst" && grep -q "10.81.0.9" "$T/dnst" && ! grep -q "e1.cdnnet.net" "$T/dnst"'
check "flowmon-dns --dns-details adds the CNAME" eval 'flows --dns-details --filter src=10.80.0.1 | grep -q "www.cdn-test.org (e1.cdnnet.net)"'
check "flowmon-dns without --dns: addresses"    eval '! flows --filter src=10.80.0.1 | grep -q "www.example.com"'
check "flowmon-dns name filter"                  eval 'flows --json --filter name=cdnnet | grep -q "10.81.0.3" && ! flows --json --filter name=cdnnet | grep -q "10.81.0.1\""'
check "flowmon-dns CSV carries the names"        eval 'flows --csv --filter dst=10.81.0.2 | grep -q ",www.cdn-test.org,e1.cdnnet.net\|www.cdn-test.org,,e1.cdnnet.net"'
check "flowmon-dns counters"                     eval 'flowstat() { "$BPFC" -m "$T/bpf" -r FM_DNS_STAT | sed -n "s/.*\[000$1\].*Value: //p"; }; [ $(( $(flowstat 3) )) -eq 7 ] && [ $(( $(flowstat 2) )) -ge 1 ]'
$DNSSEND late; sleep 0.1
check "flowmon-dns most recent answer wins"      eval 'flows --json > "$T/dns.json"; isname 10.81.0.1 dst_name new.example.com'

# Snapshots for users who aren't root: root writes them (--snapshot), others
# read them (--from, or by default from BPFC_FLOWS_SNAPSHOTS). The reader runs
# as nobody (65534); the snapshot group is nogroup (65534).
chmod 0711 "$T"
SN=$T/snap
NOBODY() { setpriv --reuid=65534 --regid=65534 --clear-groups env -i PATH="$PATH" XDG_RUNTIME_DIR="$T/nobody-run" BPFC_FLOWS_SNAPSHOTS="$SN" "$@"; }
OTHER() { setpriv --reuid=4242 --regid=4242 --clear-groups env -i PATH="$PATH" XDG_RUNTIME_DIR="$T/other-run" BPFC_FLOWS_SNAPSHOTS="$SN" "$@"; }
mkdir -p "$T/nobody-run" "$T/other-run"; chown 65534:65534 "$T/nobody-run"; chown 4242:4242 "$T/other-run"
check "snapshot: root writes one"                eval 'flows --snapshot "$SN" --group nogroup && test -f "$SN/snapshot"'
check "snapshot: directory 0750, file 0640, group nogroup" eval '[ "$(stat -c "%a %G" "$SN")" = "750 nogroup" ] && [ "$(stat -c "%a %G" "$SN/snapshot")" = "640 nogroup" ] && [ -z "$(ls -A "$SN" | grep -v "^snapshot$")" ]'
check "snapshot: --from gives the flows the maps give" eval 'flows --json > "$T/live.json" && flows --from "$SN" --json --state "$T/state-from" > "$T/from.json" &&
	python3 -c "import json,sys
a={r[\"flow_key\"]:(r[\"bytes_total\"],r[\"packets_total\"],r[\"encap\"],r[\"dst_name\"],r[\"ingress_interface\"]) for r in json.load(open(sys.argv[1]))}
b={r[\"flow_key\"]:(r[\"bytes_total\"],r[\"packets_total\"],r[\"encap\"],r[\"dst_name\"],r[\"ingress_interface\"]) for r in json.load(open(sys.argv[2]))}
sys.exit(not (a == b and len(a) > 20))" "$T/live.json" "$T/from.json"'
check "snapshot: a user in the group reads it"   eval 'NOBODY bash "$FLOWS" --from "$SN" --active 0 --json > "$T/nobody.json" && grep -q "\"encap\": \"vlan/pppoe/gre/mpls\"" "$T/nobody.json"'
check "snapshot: ... by default, without --from" eval 'NOBODY bash "$FLOWS" --active 0 --dns --filter address=10.80.0.1 | grep -q "www.cdn-test.org"'
check "snapshot: ... with its own state"         eval 'test -f "$T/nobody-run/bpfc-flows/state.prev" && [ "$(stat -c %U "$T/nobody-run/bpfc-flows/state.prev")" = nobody ]'
check "snapshot: a user outside the group cannot" eval '! OTHER bash "$FLOWS" --from "$SN" >"$T/o.log" 2>&1 && grep -q "cannot read the snapshot" "$T/o.log"'
check "snapshot: without one, a user is told how" eval 'OTHER env BPFC_FLOWS_SNAPSHOTS=/nonexistent bash "$FLOWS" --active 0 2>&1 >/dev/null | grep -q "read root.s snapshot (bpfc-flows-snapshot.service and the bpfc-view group; --from)"'
python3 - "$TOP/tests" <<'PY'
import sys, importlib.util, io, contextlib, socket
spec = importlib.util.spec_from_file_location('es', sys.argv[1] + '/flowmon-encap-send.py')
es = importlib.util.module_from_spec(spec); sys.argv = ['x', 'list']
with contextlib.redirect_stdout(io.StringIO()): spec.loader.exec_module(es)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('lo', 0))
for i in range(5): s.send(es.eth(0x0800, es.tcp_seg('10.96.0.1', 7000, '10.96.0.2', 80, 1 + 1000 * i, 1000)))
PY
sleep 1.1
check "snapshot: rates between two snapshots"    eval 'flows --snapshot "$SN" --group nogroup && NOBODY bash "$FLOWS" --active 0 --filter address=10.96.0.1 > "$T/r1" && grep -q "rate-sample: [0-9.]*s" "$T/r1" && grep -q "snapshot: [0-9]*s old" "$T/r1"'
check "snapshot: the same one read again keeps its rates" eval 'NOBODY bash "$FLOWS" --active 0 --filter address=10.96.0.1 > "$T/r2" && grep -q "rate-sample: [0-9.]*s" "$T/r2" && [ "$(grep 10.96 "$T/r1")" = "$(grep 10.96 "$T/r2")" ]'
check "snapshot: --every keeps writing"          eval 'flows --snapshot "$SN" --group nogroup --every 0.2 & p=$!; t0=$(sed -n "s/^now //p" "$SN/snapshot"); sleep 1; t1=$(sed -n "s/^now //p" "$SN/snapshot"); kill $p; wait $p 2>/dev/null; [ "$t1" -gt "$t0" ] && [ -z "$(ls -A "$SN" | grep -v "^snapshot$")" ]'
mkdir -p "$T/snap-other" "$T/snap-open"; chown 4242 "$T/snap-other"; chmod 0777 "$T/snap-open"; ln -s "$SN" "$T/snap-link"
check "snapshot: refuses a directory of another user, writable by others, or a link" eval '! flows --snapshot "$T/snap-other" 2>/dev/null && ! flows --snapshot "$T/snap-open" 2>/dev/null && ! flows --snapshot "$T/snap-link" 2>/dev/null && ! test -e "$T/snap-other/snapshot"'
check "snapshot: a group that does not exist leaves it root-only" eval 'flows --snapshot "$T/snap-g" --group no-such-group 2>&1 | grep -q "only root can read" && [ "$(stat -c "%a %G" "$T/snap-g/snapshot")" = "640 root" ]'
check "snapshot: bad ones are refused"           eval 'printf "x\n" > "$T/bad1"; head -n 3 "$SN/snapshot" > "$T/bad2"; ! flows --from "$T/bad1" >"$T/b.log" 2>&1 && grep -q "not a bpfc-flows snapshot" "$T/b.log" &&
	! flows --from "$T/bad2" >"$T/b.log" 2>&1 && grep -q "incomplete" "$T/b.log" && ! flows --snapshot "$SN" --from "$SN" >/dev/null 2>&1 && ! flows --every 5 >/dev/null 2>&1'
# Last, as it unpins a map: a flowmon program older than bpfc-flows is reported.
rm -f "$T/bpf/FM_RMETA"
check "an older flowmon program is reported"     eval 'flows 2>&1 >/dev/null | grep -q "flowmon program running is older" && flows --snapshot "$SN" --group nogroup && NOBODY bash "$FLOWS" --active 0 2>&1 >/dev/null | grep -q "flowmon program running is older"'

tests_exit
