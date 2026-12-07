#!/bin/bash
# Every packet and skb field, checked by what programs compute: each row of
# tests/fields.tab expands to get, match and set checks at every variable size,
# run once on a fixed frame with BPF_PROG_TEST_RUN (tests/prog-test-run.c).
# No traffic and no timing. tests/test-values.sh keeps the special cases
# (slices, mixed sizes, MAC literals); a new field only needs a row here.
#
#   tests/test-fields.sh            run the checks
#   tests/test-fields.sh --table    print the field table for doc/language.md
#
# Two checks need no root and run first: every field bpfc -h lists has a row
# (or an "untested" line), and doc/language.md holds the table --table prints.

cd "$(dirname "$0")/.." || exit 1
source tests/lib.sh

TAB=tests/fields.tab
declare -A FRAME SETUP KNOWN UNTESTED
ROWS=() CTX=

while read -r kw a b; do
	case $kw in
	''|'#'*) ;;
	frame)    FRAME[$a]=${b%% *}; [[ $b == *' '* ]] && SETUP[$a]="${b#* }; " ;;
	ctx)      CTX=$a ;;
	untested) UNTESTED[$a]=$b ;;
	known)    KNOWN[$a]=$b ;;
	*)        ROWS+=("$kw $a $b") ;;
	esac
done < "$TAB"

# ---- the field table (--table, and the doc check) ----------------------------
# One line per field, the first row's ops and width
doc_table() {
	local row f fr ops w name seen=" "
	echo "| Field | get | match | match %VAR | set | set %VAR | Bytes |"
	echo "|---|---|---|---|---|---|---|"
	for row in "${ROWS[@]}"; do
		read -r f fr ops w _ <<< "$row"
		case $f in
		bytes:*)  name='`bytes <off> <len>`'; w='len' ;;
		skb-cb:*) name='`skb-cb <0-4>`' ;;
		*)        name="\`$f\`" ;;
		esac
		[[ $seen == *" $name "* ]] && continue
		seen+="$name "
		y() { [[ $ops == *$1* ]] && echo yes || echo; }
		echo "| $name | $(y g) | $(y m) | $(y M) | $(y s) | $(y S) | $w |"
	done
}
if [ "$1" = --table ]; then doc_table; exit 0; fi

BEGIN_MARK='<!-- fields table: tests/test-fields.sh --table -->'
END_MARK='<!-- end of fields table -->'
echo "field table and documentation"
if diff <(sed -n "\|^$BEGIN_MARK\$|,\|^$END_MARK\$|p" doc/language.md | sed '1d;$d') <(doc_table) > /dev/null; then
	test_pass "FLD-doc-table"
else
	test_fail "FLD-doc-table (doc/language.md differs from tests/test-fields.sh --table)"
fi

# Field names in bpfc -h FIELDS, sections Layer-* and Socket buffer access
help_fields() {
	./bpfc -h 2>&1 | awk '
		/^FIELDS:/ { on = 1; next }
		on && /^  [A-Z]/ { take = ($0 ~ /Layer|Socket buffer/); next }
		on && take && /^    [a-z]/ {
			sub(/^    /, ""); sub(/  .*/, ""); gsub(/ <[^>]*>/, "")
			n = split($0, a, /, /); for (i = 1; i <= n; i++) print a[i]
		}' | sort -u
}
declare -A HAVE
for row in "${ROWS[@]}"; do HAVE[${row%% *}]=1; HAVE[${row%%:*}]=1; done
missing=
for f in $(help_fields); do
	[ -n "${HAVE[$f]}${UNTESTED[$f]}" ] || missing+=" $f"
done
[ -z "$missing" ] && test_pass "FLD-help-fields-have-rows" || test_fail "FLD-help-fields-have-rows (no row:$missing)"

# ---- the checks --------------------------------------------------------------
require_root fields
require_cmds fields ip cc

T=$(mktemp -d)
NS=bpfc-fields
MAPS=/run/bpfc-fields-maps     # its own bpffs: "ip netns exec" remounts /sys
cleanup() { ip netns del $NS 2>/dev/null; umount "$MAPS" 2>/dev/null; rm -rf "$T"; rmdir "$MAPS" 2>/dev/null; }
trap cleanup EXIT
cleanup; T=$(mktemp -d)

cc -O2 -Wall -o "$T/run" tests/prog-test-run.c || { test_fail "fields: build prog-test-run"; tests_exit; }
# The veth stays down: BPF_PROG_TEST_RUN needs no link, and a link that is
# up brings the kernel's own IPv6 (router solicitations, MLD reports from
# vt1) to vt0, where the program ran on them and overwrote the results
# (ip6-src read fe80::..., arp-htype 0x6000), at random.
ip netns add $NS && ip -n $NS link add vt0 type veth peer name vt1 ||
	{ test_skip "fields: no veth in a namespace"; tests_exit; }
mkdir -p "$MAPS" && mount -t bpf bpf "$MAPS" || { test_fail "fields: mount bpffs on $MAPS"; tests_exit; }

# A known failure (a known line's pattern matches the check's name) is a SKIP
# that says why; a known check that passes is a FAIL.
declare -A USED
known() {
	local k
	for k in "${!KNOWN[@]}"; do
		# shellcheck disable=SC2053
		[[ $1 == $k ]] && { USED[$k]=1; REASON=${KNOWN[$k]}; return 0; }
	done
	return 1
}
pass() {
	if known "$1"; then test_fail "$1 (passes now: take its known line out of $TAB)"
	else test_pass "$1"; fi
}
fail() {
	if known "$1"; then test_skip "$1 (known: $REASON)"
	else test_fail "$1 ($2)"; fi
}
expect() { [ "$2" = "$3" ] && pass "$1" || fail "$1" "got ${2:-none}, want ${3:-none}"; }

# Literals: a MAC, an IPv4 or IPv6 address, or a number. num gives the number
# (two 64-bit halves for IPv6: HI and LO); lit writes a number the way the
# value it came from was written.
hex() { printf '0x%x' "$1"; }
ip6hex() {
	local a=$1 head tail out= i n h=() t=()
	if [[ $a == *::* ]]; then head=${a%%::*}; tail=${a#*::}; else head=$a; tail=; fi
	[ -n "$head" ] && IFS=: read -ra h <<< "$head"
	[ -n "$tail" ] && IFS=: read -ra t <<< "$tail"
	n=$((8 - ${#h[@]} - ${#t[@]}))
	for i in "${h[@]}"; do out+=$(printf %04x "0x$i"); done
	for ((i = 0; i < n; i++)); do out+=0000; done
	for i in "${t[@]}"; do out+=$(printf %04x "0x$i"); done
	echo "$out"
}
kind() {
	if [[ $1 =~ ^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$ ]]; then echo mac
	elif [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo ip4
	elif [[ $1 == *:* ]]; then echo ip6
	else echo num; fi
}
num() {
	case $(kind "$1") in
	mac) NUM=$(hex "0x${1//:/}") ;;
	ip4) local o; IFS=. read -ra o <<< "$1"; NUM=$(hex $(( (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3] ))) ;;
	ip6) local h; h=$(ip6hex "$1"); HI=0x${h:0:16}; LO=0x${h:16}; NUM=$HI ;;
	*)   NUM=$(hex "$(($1))") ;;
	esac
}
lit() {
	local n=$(($2))
	case $1 in
	mac) printf '%02x:%02x:%02x:%02x:%02x:%02x' $((n >> 40 & 255)) $((n >> 32 & 255)) $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255)) ;;
	ip4) printf '%d.%d.%d.%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255)) ;;
	*)   hex "$n" ;;
	esac
}
# set val VAR to a literal: IPv6 by halves
setval() {
	num "$2"
	if [ "$(kind "$2")" = ip6 ]; then echo "set val $1[0:8] $HI; set val $1[8:] $LO;"
	else echo "set val $1 $NUM;"; fi
}

# run PROGRAM FRAME: attach, with the frame's setup commands first; run once with the skb fields of ctx; OUT = the
# frame afterwards, OUTCTX = the skb fields, MV[key] = map VAL. 1 if it did not
# compile (ERR = the message).
declare -A MV
OUT= OUTCTX= ERR=
run() {
	local info id res
	rm -rf "${MAPS:?}"/*
	MV=()
	info=$(ip netns exec $NS ./bpfc -m "$MAPS" -i vt0 -p 5 -I "$setup$1" 2>&1) || { ERR=$(head -1 <<< "$info"); return 1; }
	id=$(sed -n 's/.*BPFC_INFO id=\([0-9]*\).*/\1/p' <<< "$info")
	res=$("$T/run" "$id" "$2" "$CTX") || { ERR="prog-test-run: $res"; return 1; }
	OUT=$(sed -n 2p <<< "$res")
	OUTCTX=$(sed -n 3p <<< "$res")
	local k v
	while read -r k v; do MV[$k]=$v; done < <(./bpfc -m "$MAPS" -r VAL 2>/dev/null |
		awk '/Key:/ { print $3, $6 }')
}
# key KEY: map VAL at KEY as 0x..., empty when there is none
key() { local k; for k in "${!MV[@]}"; do [ $((k)) -eq $(($1)) ] && hex "${MV[$k]}" && return; done; }
# refused NAME PROGRAM: it must not compile
refused() {
	if ./bpfc -T -i lo "$2" > /dev/null 2>&1; then fail "$1" "compiles"; else pass "$1"; fi
}

# where WHERE BYTES FRAME_BEFORE: "ok" when the run left BYTES at WHERE
written() {
	local where=$1 want=$2 got
	case $where in
	ctx:*) got=$(tr , '\n' <<< "$OUTCTX" | sed -n "s/^${where#ctx:}=//p"); [ $((got)) -eq $((want)) ] && echo ok || echo "$(hex "$((got))")" ;;
	get)   got=$(key 8); [ -n "$got" ] && [ $((got)) -eq $((want)) ] && echo ok || echo "${got:-none}" ;;
	*)     got=${OUT:$((where * 2)):${#want}}; [ "$got" = "$want" ] && echo ok || echo "$got" ;;
	esac
}

declare -A NAMED REFUSED
for row in "${ROWS[@]}"; do
	read -r f fr ops w val new where want <<< "$row"
	F=${f//:/ }
	frame=${FRAME[$fr]} setup=${SETUP[$fr]}
	[ -n "$frame" ] || { test_fail "FLD-$f: no frame $fr"; continue; }
	N=FLD-${f//:/-}-$fr
	echo "$f ($fr)"

	# Operations the row does not list are refused (once per field)
	if [ -z "${REFUSED[$f]}" ]; then
		REFUSED[$f]=1
		vd=8; [ "$w" -gt 8 ] && vd=$w
		v1=$val; [ "$v1" = absent ] && v1=$new
		[[ $ops == *g* ]] || refused "FLD-${f//:/-}-no-get"       "decl V $vd; get $F V"
		[[ $ops == *m* ]] || refused "FLD-${f//:/-}-no-match"     "match $F $v1; drop; end-match"
		[[ $ops == *M* ]] || refused "FLD-${f//:/-}-no-match-var" "decl V $vd; set val V 1; match $F %V; drop; end-match"
		[[ $ops == *s* ]] || refused "FLD-${f//:/-}-no-set"       "set $F ${new/#-/$v1}"
		[[ $ops == *S* ]] || refused "FLD-${f//:/-}-no-set-var"   "decl V $vd; set val V 1; set $F %V"
	fi

	if [ "$val" = absent ]; then
		# get stores 0 over what was there; no match matches, not even 0
		p="decl V 8; set val V 0x5a5a; get $F V; set map VAL 1 %V;"
		[[ $ops == *M* ]] && p+=" decl W 8; set val W 0; match $F %W; set map VAL 3 1; end-match; decl X 8; $(setval X "$new") match $F %X; set map VAL 4 1; end-match;"
		[[ $ops == *m* ]] && p+=" match $F 0; set map VAL 5 1; end-match; match $F $new; set map VAL 6 1; end-match;"
		if run "$p" "$frame"; then
			expect "$N-get-0" "$(key 1)" 0x0
			[[ $ops == *M* ]] && expect "$N-no-match-var-0" "$(key 3)" "" && expect "$N-no-match-var" "$(key 4)" ""
			[[ $ops == *m* ]] && expect "$N-no-match-0" "$(key 5)" "" && expect "$N-no-match" "$(key 6)" ""
		else fail "$N-absent" "does not compile: $ERR"; fi
		if [[ $ops == *s* ]]; then
			run "set $F $new" "$frame" && expect "$N-set-unchanged" "$OUT" "$frame" || fail "$N-set-unchanged" "does not compile: $ERR"
		fi
		if [[ $ops == *S* ]]; then
			run "decl V 8; $(setval V "$new") set $F %V" "$frame" && expect "$N-set-var-unchanged" "$OUT" "$frame" || fail "$N-set-var-unchanged" "does not compile: $ERR"
		fi
		continue
	fi

	k=$(kind "$val")
	num "$val"; vn=$NUM vhi=$HI vlo=$LO
	if [ "$k" = ip6 ]; then
		off=$(lit num $((vlo ^ 1)))        # the value one bit off, by halves
		offset_set="set val X[0:8] $vhi; set val X[8:] $off;"
		offlit=$new
	else
		offset_set="set val X $(hex $((vn ^ 1)));"
		offlit=$(lit "$k" $((vn ^ 1)))
	fi
	readback=; [ "$where" = get ] && readback=" decl R 8; get $F R; set map VAL 8 %R;"

	sizes="1 2 4 8"; [ "$w" -eq 6 ] && sizes="1 2 4 6 8"; [ "$w" -eq 16 ] && sizes="1 2 4 8 16"
	first=1
	for s in $sizes; do
		if [ "$s" -lt "$w" ]; then
			# a variable too small for the field
			[[ $ops == *g* ]] && refused "$N-$s-narrow" "decl V $s; get $F V"
			continue
		fi
		if [[ $ops == *g* ]]; then
			p="decl V $s; get $F V;"
			if [ "$w" -eq 16 ]; then p+=" decl H 8; set val H %V[0:8]; set map VAL 1 %H; set val H %V[8:]; set map VAL 7 %H;"
			else p+=" set map VAL 1 %V;"; fi
			[[ $ops == *M* ]] && p+=" match $F %V; set map VAL 2 1; end-match; decl W $s; $(setval W "$val") match $F %W; set map VAL 3 1; end-match; decl X $s; $offset_set match $F %X; set map VAL 4 1; end-match;"
			[[ $ops == *m* && $first = 1 ]] && p+=" match $F $val; set map VAL 5 1; end-match; match $F $offlit; set map VAL 6 1; end-match;"
			[[ $ops == *S* ]] && p+=" set $F %V;"
			if run "$p" "$frame"; then
				if [ "$w" -eq 16 ]; then
					expect "$N-$s-get" "$(key 1) $(key 7)" "$(hex "$vhi") $(hex "$vlo")"
				else
					expect "$N-$s-get" "$(key 1)" "$vn"
				fi
				if [[ $ops == *M* ]]; then
					expect "$N-$s-match-var-get" "$(key 2)" 0x1
					expect "$N-$s-match-var" "$(key 3)" 0x1
					expect "$N-$s-match-var-off" "$(key 4)" ""
				fi
				if [[ $ops == *m* && $first = 1 ]]; then
					expect "$N-match" "$(key 5)" 0x1
					expect "$N-match-off" "$(key 6)" ""
				fi
				[[ $ops == *S* ]] && expect "$N-$s-get-set-unchanged" "$OUT" "$frame"
			else
				fail "$N-$s-get" "does not compile: $ERR"
			fi
		fi
		if [[ $ops == *S* ]]; then
			if run "decl V $s; $(setval V "$new") set $F %V;$readback" "$frame"; then
				r=$(written "$where" "$want"); [ "$r" = ok ] && pass "$N-$s-set-var" || fail "$N-$s-set-var" "wrote $r, want $want"
			else fail "$N-$s-set-var" "does not compile: $ERR"; fi
		fi
		first=0
	done
	if [[ $ops == *s* ]]; then
		if run "set $F $new;$readback" "$frame"; then
			r=$(written "$where" "$want"); [ "$r" = ok ] && pass "$N-set" || fail "$N-set" "wrote $r, want $want"
		else fail "$N-set" "does not compile: $ERR"; fi
	fi
done

# Every known line matches a check that ran
for k in "${!KNOWN[@]}"; do
	[ -n "${USED[$k]}" ] || test_fail "FLD-known $k (matches no check: take the line out of $TAB)"
done

tests_exit
