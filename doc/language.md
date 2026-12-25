# bpfc language reference

This is the full reference for the bpfc language. The [README](../README.md#language-overview) has a shorter overview with examples, and `bpfc(8)` and `bpfc -h` list every command. [flow-tracking.md](flow-tracking.md) explains flow keys for network engineers, and [firewall.md](firewall.md) the Cisco IOS ACL frontend.

- [Program structure](#program-structure)
- [Variables](#variables)
- [Branching & Control Flow](#branching--control-flow)
- [Protocol Shorthands](#protocol-shorthands)
- [tcpdump-style Matches](#tcpdump-style-matches)
- [Packet Data Fields (`get`, `set`, `match`)](#packet-data-fields-get-set-match)
- [Context Metadata (`__sk_buff`)](#context-metadata-__sk_buff)
- [ALU Math Engine (`calc`)](#alu-math-engine-calc)
- [eBPF Maps (State Tracking)](#ebpf-maps-state-tracking)
- [Flow Keys (`hash`, `pack`) and Commands Built on Them](#flow-keys-hash-pack-and-commands-built-on-them)
- [Routing & Forwarding](#routing--forwarding)
- [Structural Manipulation & Checksums](#structural-manipulation--checksums)
- [Constants, Macros, Includes and Unrolled Loops](#constants-macros-includes-and-unrolled-loops)
- [Runtime loops and jumps](#runtime-loops-and-jumps)
- [Diagnostics and logging](#diagnostics-and-logging)

## Program structure

A program is a list of commands, each ending with a semicolon (the last one may leave it out). On the command line it is one quoted string; in a file (`-f`, or a file bpfcd manages) you can put one command per line, several per line, or both. Indentation is free. A newline does not end a command: every command still needs its `;`.

**Comments.** `#` or `//` at the start of a word (at the start of a line, or after a space, a tab or a `;`) comments out the rest of the line: `drop;  # done`, `set ip-tos 0; // clear it`. Inside double quotes, or in the middle of a word (`http://...`, `a#b`), they are ordinary characters. On the command line the rest of the line is the rest of the program.

**Every word counts.** A command with more words than it takes is an error, not ignored, so a forgotten `;` is caught: `decl T 4` + newline + `set val T 7` reports `decl: unexpected 'set' and what follows (a missing ';' before it?)`. Errors name the file and line of the command, inside includes and macros too:

```
Error: drop: unexpected 'now' (a missing ';' before it?)
  at prog.bpfc:4: drop now
```

Variables (`%NAME` when read) live on the 512-byte eBPF stack. A variable holds a number in host byte order: commands convert when they read or write the packet, so a program never converts (see [Variables and byte order](#variables-and-byte-order)).

A `match` (or `if`) opens a block, and `end-match` (or `end-if`) closes it. Commands inside run only when the condition holds; blocks nest. When the program reaches its end, the packet goes on to the next filter, as if by `continue`.

## Variables
* `decl <VAR> <size>` - Create a new variable of `<size>` bytes (1, 2, 4, 6, 8 or 16). 6 is a MAC: a 48-bit number in an 8-byte slot, 6 bytes wide for [slices](#parts-of-a-variable). A 16-byte variable holds an IPv6 address (its packet bytes), for `get`, `set` and `match` of `ip6-src`/`ip6-dst`. A name is a letter or `_`, then letters, digits or `_` (at most 31; names starting `__` are the compiler's). Declaring a variable again with the same size zeroes it; with another size it is an error (`free` it first).
* `set val <VAR> <%VAR | int | MAC>` - Set a variable to a number, a MAC (`set val GW 02:00:00:00:00:01`, as a number like `get src-mac` stores it) or another variable's value. Either side can be a byte slice: `set val B %A[1:3]`, `set val A[0:2] 0xffff` ([Parts of a variable](#parts-of-a-variable)). The value must fit: `decl B 1; set val B 300` is an error. Copying a wider variable into a narrower one (`set val B %W` with W 4 bytes) keeps the low bytes and warns; `set val B %W[-1:]` says it is meant and does not warn. A negative number is stored as its two's complement and fits when it is within the signed range (`-128` in 1 byte).
* `free <VAR>` - Free `VAR` from the stack, making space available for later variables. Freeing a name that is not declared (or already freed) is an error.

**Numbers.** Wherever a command takes a number (`set val`, `calc`, `if`, `match val`) it is decimal, `0x` hex (a leading `0` is octal), optionally negative, or a MAC. Anything else is an error that says so: `abc`, `12abc` and `10.1.2.3` used to read as 0, 12 and 10. Write an IPv4 address in hex there (10.1.2.3 = `0x0a010203`); the fields themselves (`match ip-src 10.1.2.3`) and [calc expressions](#expressions-calc-var--expression) take addresses.

### Variables and byte order
A variable holds a **number**, in host byte order: 443, 0x0800, 10.0.0.1 as 0x0a000001. Packets carry numbers in network byte order (high byte first). bpfc converts at the packet, in both directions, so you can rely on every variable being a plain number and never convert it yourself.

How a variable gets its value:

| Command | What the variable holds |
|---|---|
| `get <field> V` | the field's value: `get tcp-dst P` gives 443, `get ip-src A` 0x0a000001, `get eth-proto E` 0x0800, `get mpls-label L` the label |
| `get bytes <off> <len> V` | the number the bytes spell, high byte first: bytes `0a 00 00 01` give 0x0a000001 |
| `set val V <n \| %W>` | the number given |
| `calc <op> V ...`, `calc-map ... OLD` | the result |
| `get map M <key> V` | the 64-bit map value, as `bpfc -r` prints it |
| `transport`, `fib-lookup`, `calc-csum`, `pack`, `hash`, `unpack`, `get time\|cpu\|random\|skb-*` | numbers (`%FIB_IP_DST` and `%FIB_IFINDEX` too) |

And how the packet gets it back:

| Command | What is written or compared |
|---|---|
| `set <field> <n \| %V>` | the number, in network order (`set tcp-dst %P` with P = 443 writes `01 bb`) |
| `set bytes <off> <len> <n \| %V>` | the number, high byte first: `get bytes 26 4 A; set bytes 30 4 %A` copies four bytes as they are |
| `match <field> <n \| %V>`, `match val`, `if` | numbers, so `get tcp-dst P; if P eq 443` and `match tcp-dst %P` agree; `if M eq 02:00:00:00:00:01` compares a MAC |
| `set map`, `pack`/`hash` keys, `count` | 64-bit numbers, the same ones `bpfc -r`/`-w`/`-K`/`-H` show and take |

**Sizes.** `get` creates a variable of the field's size when it does not exist yet. A variable declared wider than the field holds the same number (`decl P 4; get tcp-dst P` gives 443, not 443 << 16); one narrower than the field is an error. `set <field>` writes the field's width of the number. `get` into an undeclared variable declares it at the field's size (`get tcp-dst P` makes P 2 bytes; the table in [Which fields take which operations](#which-fields-take-which-operations) gives each size), and into a declared one smaller than the field is an error that says how big it must be. `calc` wraps at the variable's size, like C integers (`decl B 1; set val B 255; calc add B 1` holds 0); `set val` refuses a value that does not fit. Comparisons are unsigned: `set val V -1; if V gt 5` is true, since -1 is stored as the largest number. Variables of different sizes compare as the numbers they hold (at 64 bits when either is 8 bytes), so `decl A 4; decl B 8; if A eq %B` is true only when B holds A's value, and `match tcp-dst %V` never matches a V above 65535.

**MACs are numbers too.** `get src-mac`/`dst-mac`/`arp-sha`/`arp-tha`, `%FIB_SMAC` and `%FIB_DMAC` hold the MAC as a 48-bit number, the first byte highest: 02:66:77:88:99:aa is 0x0266778899aa, the same as `pack K src-mac` and as `get bytes 6 8 X; calc rsh X 16`. `set`, `match` and `push-eth` take such a variable, `set val` and `if` take MAC literals, and `calc rsh M 40; calc and M 1` is the group (multicast) bit. A variable `get` creates for a MAC is 6 bytes wide for slices (`%M[0:3]` is the OUI); one declared `decl M 8` keeps its 8. (Before this, a MAC variable held the 6 packet bytes, which read as a byte-reversed number: 0xaa9988776602.)

**The exception holds bytes, not a number:** a **16-byte variable** holds an IPv6 address as its 16 packet bytes, for `get`/`set`/`match` of `ip6-src`/`ip6-dst` (a smaller variable is a compile error there). Don't use it whole with `calc` or comparisons; take [slices](#parts-of-a-variable) of it (`%S[0:8]` is the /64 prefix as a number) with `set val`, `if` or in a `calc` expression.

### Parts of a variable
`set val` reads and writes byte slices: `%VAR[a:b]` is bytes `a` to `b-1` of `VAR`, counted from the highest byte of its declared size (the first byte on the wire), like Python. `[i]` is one byte, a missing bound is the start or the end, and negative indexes count from the end (`-1` the last byte). Every index is checked when compiling.

| For `get ip-src A` with 10.1.2.3 (A is 4 bytes) | gives |
|---|---|
| `set val B %A[0]` | 0x0a |
| `set val B %A[1:3]` | 0x0102 |
| `set val B %A[-1]` | 0x03 |
| `set val B %A[-2:]` | 0x0203 |
| `set val A[1:2] 0xff` | A = 0x0aff0203 (the other bytes stay) |
| `set val A[1:2] %D[3:4]` | byte 1 of A from byte 3 of D |

* A slice read is a number, right-aligned: the destination must be at least as wide (`decl B 2; set val B %A[1:3]`).
* A slice written keeps the other bytes; the source must fit: a constant within the slice, another slice of the same length, or a variable no wider than the slice (`%X[-2:]` takes part of a wider one).
* The same variable can be on both sides (`set val A[0:2] %A[1:3]`): the source is read first.
* Indexes go by the declared size, not the value: after `decl P 8; get tcp-dst P`, `%P[0:2]` is 0 and `%P[-2:]` is the port. Negative indexes take the low bytes whatever the size.
* A MAC variable (`get src-mac M`, `decl M 6`) is 6 bytes wide: `%M[0:3]` is the OUI, `%M[-3:]` the device part.
* A 16-byte variable is its 16 address bytes: `%S[0:8]` is the /64 prefix, `%S[-8:]` the interface ID, and `set val S[8:16] %T[8:16]` copies 8 bytes between addresses (up to 16 between two 16-byte variables).
* Errors when compiling: an index outside the variable, an empty slice (`[2:2]`), more than 8 bytes into a number, slices of different lengths, a value that does not fit, and a variable as an index (`%A[%I:2]`; use `$(...)`).
* `if`, `match val` and `match <field> %VAR` compare slices too, as numbers at 64 bits: `if A[0] eq 10`, `if A[3] lt %D[3]`, `match tcp-dst %P[-2:]`. At most 8 bytes at a time, so an IPv6 address takes two:

  ```
  const NET 0x20010db800000000;          # 2001:db8::/64
  const HOST 0x1;                        # ::1
  get ip6-src S;
  match S[0:8] eq $NET;
      match S[8:] eq $HOST;
          drop;
      end-match;
  end-match;
  ```
  (`match ip6-src 2001:db8::1` does the same for a constant address; slices let you compare halves, prefixes or two variables.) A constant must fit in the slice (`if S[0:1] eq 256` is an error).
* Other commands don't take slices: copy the bytes into a variable first (`set val B %A[0:2]; set map M %B 1`). Only `set val` writes into a slice.

**No byte-order conversion.** `calc hton` and `calc ntoh` were removed and are compile errors: every command above already converts, so a leftover `hton` would swap a value twice. `calc bswap <VAR> <bits>` is still there for data that really is byte-reversed (a little-endian field in a payload, say). A `calc bswap` on a variable that still holds a packet field as `get` stored it warns: bpfc 0.1.x programs added one there to undo a byte-order bug, and in 0.2.0 it reverses a correct value. Any other command that names the variable in between (`set val`, `calc`, a map write) silences it.

**Stack layout.** The 512-byte stack holds 128 bytes of fixed scratch used inside single instructions, then one 8-byte slot per variable (two for a 16-byte one), as many as the program declares, up to 48 slots. Instructions that need more scratch (`fib-lookup`: 72 bytes, `push-eth`: 32, the byte-insertion and deletion commands) take it below the variables and give it back when they finish. `xor-packet` and the TCP/UDP checksums stage packet data in chunks of up to 256 bytes: with more than 16 variables the chunks get smaller (down to 8 and 4 bytes), which works the same but costs more verifier instructions. The variables `fib-lookup` adds (`FIB_RESULT`, `FIB_SMAC`, `FIB_DMAC`, `FIB_IP_DST`, `FIB_IFINDEX`) count as five. If something does not fit, bpfc says which instruction needs how much; `free` variables you no longer need.

## Branching & Control Flow
* `match|if <field> <value>` - Opens a conditional block. If the packet field does not match the value, execution jumps past the block.
* `match|if val %VAR <op> <val | %VAR>`, or the short form `if <VAR> <op> <val | %VAR>` - Compares variables (or [byte slices](#parts-of-a-variable) of them: `if S[0:8] eq %D[0:8]`) logically: `eq` or `==`, `ne` or `!=`, `lt` or `<`, `gt` or `>`, `le` or `<=`, `ge` or `>=` (unsigned). `seq-lt`, `seq-le`, `seq-gt`, `seq-ge` compare 32-bit wrapping counters such as TCP sequence numbers (serial-number order, RFC 1982: A is before B when `(int32)(A - B) < 0`), valid while the two are less than 2^31 apart.
* `else` - Inverse of match/if criteria. A block has at most one `else`: a second one is an error (it used to run the first branch and the second `else` both).
* `end-match|end-if` - Closes the most recent block. `end-match` is for a `match` block and `end-if` for an `if` block; closing one with the other still works but warns, naming where the block was opened. A program may end with blocks still open: they close at the end.

**Terminal commands** end the program for this packet. Each must be the last command of the program, or be followed by `end-match`, `end-if` or `else`. A block whose two branches both end in one (`if …; drop; else; accept; end-if`) ends the packet too, so a command after it is an error (it can never run; the kernel used to refuse the program with an "unreachable instruction" dump).

* `continue` - Pass the packet on: TC evaluates the next filter (the next priority). A program that reaches its end without a terminal command does the same.
* `accept` - Accept the packet without running the filters after this one.
* `drop` - Silently drop the packet.
* `reclassify` - Restart TC evaluation from the first filter.
* `redirect`, `redirect-neigh` - Send the packet out of another interface (see [Routing & Forwarding](#routing--forwarding)).
* `tx` - XDP only: send the packet back out of the interface it arrived on.

In XDP programs `accept` and `continue` both pass the packet on (XDP_PASS); see the README's [XDP](../README.md#tc-and-xdp-hooks) section.

## Protocol Shorthands
Quick boolean filters for specific L2/L3 types. Use as standalone matches (e.g., `match tcp;`).
* Supported: `ip`, `ip6`, `arp`, `icmp`, `gre`, `tcp`, `udp`, `igmp`, `ospf`, `pim`, `esp`, `rsvp`, `l2tp`, `vlan`, `qinq`.

## tcpdump-style Matches
* `match host <addr | %VAR>` / `match net <prefix>` - IPv4 source or destination.
* `match port <n | lo-hi | %VAR>` - TCP, UDP or SCTP source or destination port (IPv4, not later fragments); `match src-port ...`, `match dst-port ...` one side.
* `match dscp <name | 0-63>`, `match ecn <not-ect | ect1 | ect0 | ce | 0-3>` - IPv4. DSCP names: `default`/`be`/`cs0`, `le`, `cs1`-`cs7`, `af11`-`af43`, `va`, `ef`; `set dscp` / `set ecn` take them too.

## Packet Data Fields (`get`, `set`, `match`)
Fields support extraction (`get <field> <VAR>`), assignment (`set <field> <val | %VAR>`), and evaluation (`match <field> <val | %VAR>`). Subnets (`10.0.0.0/24`) and port ranges (`80-100`) are fully supported. Numbers may be decimal or `0x` hex anywhere. Values are checked when compiling: a number must fit the field (port 0-65535, `ip-tos` 0-255, `vlan-id` 0-4095, ...), addresses must be complete (`10.0.0.300`, `10.0.0` or a 5-byte MAC are errors), and a range must be low-high; `redirect`/`clone` to an interface that does not exist is an error too. Variables hold host-order values, so `match <field> %VAR` compares with what `get <field>` stored (for `mpls-label`, the label itself). `match vlan` / `match qinq` look at the offloaded tag, or at the frame when no tag is offloaded.

* **L2:** `dst-mac`, `src-mac`, `eth-proto`, `vlan-id` (`set vlan-id` replaces the id of the tag and keeps its priority and TPID; without a tag it adds an 802.1Q one)
* **IPv4:** `ip-src`, `ip-dst`, `ip-tos`, `ip-proto` (`set ip-src`/`ip-dst` update the IP checksum and the TCP/UDP checksum, whose pseudo-header covers the addresses; a UDP checksum of 0 stays 0)
* **IPv6:** `ip6-src`, `ip6-dst`, `ip6-tclass`, `ip6-flow`, `ip6-proto`
* **L4:** `tcp-src`, `tcp-dst`, `udp-src`, `udp-dst`, and `match tcp-flags <flag>...` (all of FIN, SYN, RST, PSH, ACK, URG given must be set; any case; an unknown flag is an error), `icmp-type`. These follow the real IPv4 header length (IHL), so packets with IP options are read and rewritten at the right place (they used to be read at fixed offsets that assume a 20-byte header). Each belongs to its protocol over IPv4: `tcp-*` and `tcp-flags` to TCP, `udp-*` to UDP, `icmp-type` to ICMP. On any other packet, and on a later fragment (which has no L4 header), a match does not match, `get` stores 0 and `set` changes nothing. (`match tcp-dst 53` used to match UDP DNS as well, and `set icmp-type` on a TCP packet overwrote its source port.) `src-port` and `dst-port` are the ones for any protocol.
* **ARP:** `arp-htype`, `arp-ptype`, `arp-hlen`, `arp-plen`, `arp-oper`, `arp-sha`, `arp-tha`, `arp-spa`, `arp-tpa`
* **MPLS:** `mpls-label`, `mpls-bos`
* **GRE:** `gre-key`, `gre-proto` (any IHL; the key is found after the checksum when the C bit is set)
* **TCP (IPv4, any IHL; `get` only):** `tcp-seq`, `tcp-ack`, `tcp-flags` (the flags byte: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10), `tcp-win` (unscaled), `tcp-hlen` (header length incl. options, bytes). 0 when the packet is not IPv4 TCP.
* **Offsets and lengths (IPv4, any IHL; `get` only):** `l4-off` (offset of the TCP/UDP/... header in the frame), `payload-off` (TCP: after the options, UDP: after 8 bytes), `payload-len` (from the IP total length, so Ethernet padding is not counted). Use them with variable offsets: `get bytes %OFF 4 V`.
* **Flow key (`get` only):** `flow-key [reverse | symmetric]` - the same as `hash VAR 64 [reverse | symmetric] ip-src ip-dst ip-proto src-port dst-port` (below): a 64-bit hash of the IPv4 addresses, protocol and TCP/UDP/SCTP ports (never 0; 0 for non-IPv4; ports 0 for fragments). `reverse` is the key of the opposite direction, so a returning ACK finds its data flow's map entry; `symmetric` is the same key for both directions. (Its values changed when `hash` was added: maps keyed by it start new entries after an upgrade.)
* **Any-protocol fields (`get`, `set` ports):** `src-port`, `dst-port` (TCP, UDP or SCTP; 0 for other protocols and fragments; `set` rewrites TCP or UDP with the checksum), `dscp`, `ecn` (`set` keeps the other bits of the TOS byte; names above), `ip-ttl`, `icmp-type`, `icmp-code`, `icmp-id` (`get` only; `icmp-id` for echo requests and replies), `l4-proto` (`get` only: the transport protocol, for IPv6 after the extension headers) and `frag-off` (`get` only: the fragment offset, 0 when the packet is not a later fragment).
* **Generic:** `bytes <offset | %VAR> <length>` - with a variable offset the bytes are read with `bpf_skb_load_bytes` (0 if outside the packet) and written with `bpf_skb_store_bytes` (nothing written if outside). Lengths 1, 2, 4 and 8. Both directions use network byte order for the packet: `get bytes` gives the number the bytes spell (high byte first), and `set bytes` writes a number that way, from a constant or a variable alike, so a value read with `get bytes` goes back unchanged (`get bytes 26 4 A; set bytes 30 4 %A` copies four bytes). (Before 5bfe81c, `set bytes` wrote a variable in host byte order and programs used `calc hton` first; `calc hton` is now an error, so take those out.)

### Which fields take which operations
What each field supports, and its size: declare a variable for `get` at least that size (an IPv6 address needs 16 bytes). `match tcp-flags` takes flag names, not a number (above). tests/fields.tab is where this comes from: tests/test-fields.sh checks every entry with `BPF_PROG_TEST_RUN`, including that the operations left blank are refused, and fails when this table and `tests/test-fields.sh --table` differ.

<!-- fields table: tests/test-fields.sh --table -->
| Field | get | match | match %VAR | set | set %VAR | Bytes |
|---|---|---|---|---|---|---|
| `dst-mac` | yes | yes | yes | yes | yes | 6 |
| `src-mac` | yes | yes | yes | yes | yes | 6 |
| `eth-proto` | yes | yes | yes | yes | yes | 2 |
| `vlan-id` | yes | yes | yes | yes | yes | 2 |
| `arp-htype` | yes | yes | yes | yes | yes | 2 |
| `arp-ptype` | yes | yes | yes | yes | yes | 2 |
| `arp-hlen` | yes | yes | yes | yes | yes | 1 |
| `arp-plen` | yes | yes | yes | yes | yes | 1 |
| `arp-oper` | yes | yes | yes | yes | yes | 2 |
| `arp-sha` | yes | yes | yes | yes | yes | 6 |
| `arp-spa` | yes | yes | yes | yes | yes | 4 |
| `arp-tha` | yes | yes | yes | yes | yes | 6 |
| `arp-tpa` | yes | yes | yes | yes | yes | 4 |
| `mpls-label` | yes | yes | yes | yes | yes | 4 |
| `mpls-bos` | yes | yes | yes | yes | yes | 1 |
| `ip-src` | yes | yes | yes | yes | yes | 4 |
| `ip-dst` | yes | yes | yes | yes | yes | 4 |
| `ip-tos` | yes | yes | yes | yes | yes | 1 |
| `ip-proto` | yes | yes | yes | yes | yes | 1 |
| `ip-ttl` | yes |  |  |  |  | 1 |
| `dscp` | yes | yes |  | yes | yes | 1 |
| `ecn` | yes | yes |  | yes | yes | 1 |
| `ip6-src` | yes | yes | yes | yes | yes | 16 |
| `ip6-dst` | yes | yes | yes | yes | yes | 16 |
| `ip6-proto` | yes | yes | yes | yes | yes | 1 |
| `ip6-tclass` | yes | yes | yes | yes | yes | 1 |
| `ip6-flow` | yes | yes | yes | yes | yes | 4 |
| `gre-proto` | yes | yes | yes |  |  | 2 |
| `gre-key` | yes | yes | yes |  |  | 4 |
| `tcp-src` | yes | yes | yes | yes | yes | 2 |
| `tcp-dst` | yes | yes | yes | yes | yes | 2 |
| `udp-src` | yes | yes | yes | yes | yes | 2 |
| `udp-dst` | yes | yes | yes | yes | yes | 2 |
| `src-port` | yes | yes | yes | yes | yes | 2 |
| `dst-port` | yes | yes | yes | yes | yes | 2 |
| `icmp-type` | yes | yes | yes | yes | yes | 1 |
| `icmp-code` | yes |  |  |  |  | 1 |
| `icmp-id` | yes |  |  |  |  | 2 |
| `tcp-flags` | yes |  |  |  |  | 1 |
| `tcp-seq` | yes |  |  |  |  | 4 |
| `tcp-ack` | yes |  |  |  |  | 4 |
| `tcp-win` | yes |  |  |  |  | 2 |
| `tcp-hlen` | yes |  |  |  |  | 1 |
| `l4-off` | yes |  |  |  |  | 2 |
| `payload-off` | yes |  |  |  |  | 2 |
| `payload-len` | yes |  |  |  |  | 2 |
| `l4-proto` | yes |  |  |  |  | 1 |
| `frag-off` | yes |  |  |  |  | 2 |
| `bytes <off> <len>` | yes |  |  | yes | yes | len |
| `skb-mark` | yes | yes | yes | yes | yes | 4 |
| `skb-priority` | yes | yes | yes | yes | yes | 4 |
| `skb-cb <0-4>` | yes | yes | yes | yes | yes | 4 |
| `tstamp` | yes |  |  | yes | yes | 8 |
| `protocol` | yes | yes | yes | yes | yes | 2 |
| `len` | yes | yes | yes | yes | yes | 4 |
| `queue` | yes | yes | yes | yes | yes | 2 |
| `skb-hash` | yes | yes | yes | yes | yes | 4 |
| `skb-ifindex` | yes | yes | yes |  |  | 4 |
| `skb-ingress` | yes | yes | yes |  |  | 4 |
| `gso-segs` | yes | yes | yes |  |  | 4 |
| `dev-type` | yes | yes | yes |  |  | 2 |
<!-- end of fields table -->

## Context Metadata (`__sk_buff`)
* `len` - Packet length (`u32`). `set len <n | %V>` changes it (`bpf_skb_change_tail`: trims the packet, or adds zero bytes at the end).
* `protocol` - Protocol stored in sk_buff, as an EtherType (`match protocol 0x0800`; `get` stores it in host order).
* `skb-ifindex` - Interface number associated with sk_buff.
* `dev-type` (get/match), `dev-kind` (match) - The device type (`skb->dev->type`, ARPHRD: 1 Ethernet, 772 loopback, 778 GRE, 768 IPIP, 65534 none, e.g. wireguard and tun) and kind (`veth`, `gre`, `vxlan`, ...; `nic` without a kind, `lo`) of the `-i` interface. They are looked up when compiling (TC programs cannot read `skb->dev`), so a match costs no instructions: it is always true, or its block is never entered. Without `-i`, pass `-s IFTYPE=<n> -s IFKIND=<kind>`.
* `skb-ingress` - Ingress interface number associated with sk_buff.
* `skb-mark` - Netfilter/iptables firewall mark (`u32`).
* `skb-hash` - RPS flow hash (`u32`).
* `skb-priority` - `skb->priority`: the prio/pfifo_fast band, or an HTB class (major:minor as `0xMMMMmmmm`) the packet is queued in (`u32`).
* `gso-segs` - (`get`/`match` only) the number of segments a GSO/GRO packet is made of (`skb->gso_segs`); 0 or 1 for an ordinary packet.
* `tstamp` - `skb->tstamp`, 64-bit ns. On egress, a time in the future (CLOCK_MONOTONIC, as `get time`) holds the packet until then under the fq qdisc (earliest-departure-time pacing).
* `skb-cb <0-4>` - 20-byte control buffer array (5x `u32` slots) for passing state across tail-calls and to the next TC priority.
* `cpu` - (`get` only) number of the CPU running the program.
* `time` - (`get` only) CLOCK_MONOTONIC in ns (`bpf_ktime_get_ns`), into an 8-byte variable.
* `random` - (`get` only) a pseudo-random 32-bit number (`bpf_get_prandom_u32`).
* `queue` - Hardware TX queue mapping.

## ALU Math Engine (`calc`)
Performs mathematically-safe eBPF operations on standard 32/64-bit variables.
* `calc <op> <DST_VAR> <val | %SRC_VAR>`
* Operators: `add`, `sub`, `mul`, `div`, `or`, `and`, `lsh`, `rsh`, `mod`, `xor`. Unsigned, at 64 bits, then stored at the variable's size.
* A constant divisor or modulus of 0, or a shift by 64 or more (or a negative one), is an error when compiling (the kernel would refuse the program). At run time a variable that is 0 behaves as the kernel defines: `div` by it gives 0, `mod` by it leaves the value unchanged.
* `calc not <VAR>` - Unary bitwise inversion.
* `calc bswap <VAR> [bits]` - Reverses the byte order (16, 32 or 64 bits; by default the variable's size). Packet fields never need it ([Variables and byte order](#variables-and-byte-order)); it is for data that really is byte-reversed. `calc hton` and `calc ntoh` were removed.

### Expressions: `calc <VAR> = <expression>`
For anything more than one operation, write the formula. It is worked out at run time, on the values the variables hold when the packet arrives:

```
calc X = 10 * (X + Y) / 2;
calc HLEN = (VER_IHL & 0x0f) * 4;
calc PAYLOAD = IPLEN - HLEN - TCPHLEN;
```

**Operators**, highest precedence first. These are C's operators and C's order, so `A + B * C` is `A + (B * C)` and `A - B - C` is `(A - B) - C`; use parentheses whenever you are not sure.

| Precedence | Operators | Meaning |
|---|---|---|
| 1 | `( )` | grouping |
| 2 | `-X` `~X` `!X` `+X` | negate, invert the bits, logical not (1 if X is 0, else 0) |
| 3 | `*` `/` `%` | multiply, divide, remainder |
| 4 | `+` `-` | add, subtract |
| 5 | `<<` `>>` | shift left, shift right |
| 6 | `<` `<=` `>` `>=` | compare: 1 if true, 0 if false |
| 7 | `==` `!=` | equal, not equal: 1 or 0 |
| 8 | `&` | bitwise AND |
| 9 | `^` | bitwise XOR |
| 10 | `\|` | bitwise OR |
| 11 | `&&` | logical AND: 1 if both are not 0 |
| 12 | `\|\|` | logical OR: 1 if either is not 0 |
| 13 | `C ? A : B` | A if C is not 0, else B |

Watch the C traps: `<<` is weaker than `+` (`A + B << 2` is `(A + B) << 2`), and `&` is weaker than `==` (`A & 3 == 1` is `A & (3 == 1)`; write `(A & 3) == 1`).

**Operands:**
* variables, written `X` or `%X` (both mean the same here);
* [slices](#parts-of-a-variable) of them, `%S[0]` or `S[1:3]`, at most 8 bytes; a 16-byte (IPv6) variable only as a slice, such as `S6[8:16]`;
* numbers: decimal or `0x` hex (a leading `0` is octal);
* MACs, `02:11:22:33:44:55` (the 48-bit number), and IPv4 addresses, `10.1.2.3` (the number 0x0a010203);
* preprocessor constants, `$MTU` and `$(...)`. They become numbers before compiling.

`%` is the remainder when it stands between two values, and the start of a variable name when a value is expected: `%X%%Y` is X remainder Y. Spaces are optional.

**The destination** is a declared variable, or a slice of one: `calc X[0:2] = Y + 1` writes the two high bytes of X and keeps the other two. A 16-byte variable can only take a slice of at most 8 bytes.

**Numbers are unsigned and 64-bit**, as in `calc <op>`. The result is stored at the destination's size, so it wraps like a C integer (`decl B 1; set val B 255; calc B = B + 1` holds 0). There are no negative numbers: `-1` is the largest value, `A - B` with B larger wraps around, and `/` and `>>` treat every value as positive (`>>` shifts in zeros).

**Division** follows `calc div` and `calc mod`. Dividing by a constant 0, or shifting by a constant of 64 or more, is a compile error. That includes a constant that only becomes 0 after folding, like `X / (2 - 2)`. At run time, a variable divisor that is 0 gives what the kernel defines: `X / 0` is 0 and `X % 0` is X. A shift by a variable uses its low 6 bits.

**Fits.** A whole-constant expression that does not fit the destination is an error, as in `set val`. A non-constant one gives a warning when a value wider than the destination goes into it: `decl X 1; decl Y 4; calc X = Y * 3` warns that only the low 8 bits are kept. Mask it (`calc X = (Y * 3) & 0xff`) or declare X larger. Arithmetic on values that already fit does not warn (`calc N = N + 1`): like `calc add`, it wraps at the destination's size.

**Cost.** Constant parts are worked out when compiling (`$(1 << 4) + 2 * 3` is one number), and a constant operand goes straight into the instruction. Comparisons and `?:` take a few jumps each. A formula is never slower than the same steps written as `calc <op>` lines. `calc X = X + 3` compiles to exactly the code of `calc add X 3`.

#### The long way and the short way
An MPLS label stack entry is label (20 bits), traffic class (3), bottom of stack (1) and TTL (8). Step by step:

```
set val MPLS1 20;
calc lsh MPLS1 3; calc or MPLS1 0;     # traffic class
calc lsh MPLS1 1; calc or MPLS1 1;     # bottom of stack
calc lsh MPLS1 8; calc or MPLS1 64;    # TTL
```

As one formula:

```
calc MPLS1 = (20 << 12) | (0 << 9) | (1 << 8) | 64;
```

With variables instead of numbers it is just as short: `calc MPLS1 = (LABEL << 12) | (TC << 9) | (BOS << 8) | TTL`.

More examples:

```
# the DSCP and ECN bits back into one TOS byte
calc TOS = (DSCP << 2) | (ECN & 3);

# TCP payload bytes: IP total length minus the IP and TCP headers
get ip-len IPLEN; get bytes 14 1 VI; get tcp-hlen TH;
calc PAYLOAD = IPLEN - (VI & 0x0f) * 4 - TH;

# the smaller of two values (a clamp)
calc RATE = RATE > $MAX ? $MAX : RATE;

# rate in kbit/s from bytes and nanoseconds, guarding against 0
calc KBPS = DT == 0 ? 0 : BYTES * 8 * 1000000 / DT;

# the subnet of an address (a /24) and a host's place in it
get ip-src SRC;
calc NET = SRC & 0xffffff00;
calc HOST = SRC - 10.1.2.0;

# 1 when the destination MAC is multicast
get dst-mac M;
calc MC = (M >> 40) & 1;

# count a packet in one of 4 buckets by size: 0-127, 128-511, 512-1023, 1024+
get len L;
calc BUCKET = L < 128 ? 0 : L < 512 ? 1 : L < 1024 ? 2 : 3;
```

## eBPF Maps (State Tracking)
Allows persistent data storage across packets and network interfaces.
* `get map <MAP_NAME> <key | %VAR> <VAL_DST_VAR>` - Loads value into variable (defaults 0 if missing).
* `set map <MAP_NAME> <key | %VAR> <val | %VAR>` - Updates or creates a 64-bit map entry.
* `save-packet <MAP_NAME> <len | %VAR> [src-offset | %VAR [dst-offset | %VAR]]` - Save packet data of specified length into a per-CPU map.
* `save-packet-keyed <MAP_NAME> <key | %VAR> <len | %VAR> [src-offset | %VAR [dst-offset | %VAR]]` - Save packet data of specified length into a global map into key number specified, allowing for storing packet contents for later recovery.
* `load-packet <MAP_NAME> <len | %VAR> [src-offset | %VAR [dst-offset | %VAR]]` - Load data of specified length from per-CPU map into packet.
* `load-packet-keyed <MAP_NAME> <key | %VAR> <len | %VAR> [src-offset | %VAR [dst-offset | %VAR]]` - Load data of specified length from keyed map into packet.
* `buffer-map <MAP_NAME> [size]` / `shared-buffer-map <MAP_NAME> [entries [size]]` - Declare a buffer map with smaller values (default 18000 bytes, 10000 shared entries) before using it. A copy at a constant offset may fill the rest of the entry; with a variable offset, offset and length are each capped at size/2. A pinned map of other sizes is replaced.
* Map names are pinned as `<map_dir>/<MAP_NAME>`: 1-31 characters, no `/`. The kernel keeps the last 15 characters of `[A-Za-z0-9_.]` as the map's own name (other characters become `_`), so names of 15 such characters or fewer show unchanged in `bpftool`.
* `array-map <MAP_NAME> <entries>` - Declare an array of 64-bit values (keys 0..entries-1) instead of the default 10000-entry LRU hash map: never evicts, all entries start at 0. Works with `get map`, `set map`, `calc-map`, `-r` and `-w`. A pinned map of another size is replaced.
* `hash-map <MAP_NAME> <entries>` - Declare the default LRU hash map with `entries` (1-16777216) instead of 10000. Comes before the map's first use; a pinned map of another size is replaced. Programs that use the map without declaring it take it as pinned.
* `tcp-option <kind | %VAR> <OFF_VAR> [LEN_VAR]` - Walks the TCP options (IPv4, any IHL) and sets `OFF_VAR` to the frame offset of the first option of that kind and `LEN_VAR` to its length byte; both 0 if there is none. Read or change the option with `get bytes` / `set bytes` / `fill-bytes` at `%OFF_VAR`.
* `fill-bytes <offset | %VAR> <len | %VAR> <byte | %VAR>` - Overwrite 1-64 packet bytes with one value (e.g. 1 to turn TCP options into NOPs). Nothing is written when the length is 0 or over 64, or the range is outside the packet. Checksums are not updated: on egress, locally sent TCP/UDP still has its checksum completed after the program (over the bytes as rewritten), so leave it; for forwarded or received packets follow with `recalc-tcp-csum`.
* `calc-map <add|or|and|xor|xchg> <MAP_NAME> <key | %VAR> <val | %VAR> [OLD_VAR]` - Atomic update of a 64-bit map value (created as 0); `OLD_VAR` receives the previous value. Safe when several CPUs update the same key, unlike `get map` + `set map`.
* `xor-packet <MAP_NAME> <len> [src [dst]]` / `xor-packet-keyed <MAP_NAME> <key> <len> [src [dst]]` - XOR packet bytes into a buffer (atomically; dst is a multiple of 8). Building block for XOR parity / FEC.
* `lz-compress <MAP> <len> <OUT> [max]` / `lz-decompress <MAP> <len> <OUT> [max]` - Compress (or decompress) the first `len` bytes (1-2048, a number or `%VAR`) of the per-CPU `buffer-map` entry into the same entry at offset 2048; `OUT` gets the output length, or 0 if it would be longer than `max` (compress: default `len - 1`, so 0 means "does not shrink"; decompress: default 2048) or the input is malformed. The map needs entries of at least 12352 bytes (`buffer-map Z 12352`): input, output, a hash table and the loop state. Fill it with `save-packet` and write the result back with `load-packet Z %OUT 2048 <offset>`. Format: byte-oriented LZ77 with a 2 KiB window (`0x00-0x7F`: a run of 1-128 literal bytes follows; `1LLLLDDD DDDDDDDD`: copy 3-18 bytes from 1-2048 back). Runs in a `bpf_loop` (kernel 5.17, needs the BPF JIT); the verifier checks the body once, about 900 instructions.
* `zero-buffer <MAP_NAME> <len> [dst]` / `zero-buffer-keyed <MAP_NAME> <key> <len> [dst]` - Zero part of a buffer.

## Flow Keys (`hash`, `pack`) and Commands Built on Them
A key picks a map entry: per host, per flow, per conversation. [flow-tracking.md](flow-tracking.md) explains them for network engineers, with examples (NAT, load sharing, CoPP, policers, accounting, sampling, duplicate removal).
* `pack <VAR> [symmetric|reverse] <field>[:bits] ...` - The fields side by side, the first in the highest bits: `pack K ip-src ip-dst` is `src << 32 | dst`. Exact and readable (`bpfc -r -K`), at most 64 bits. Fields have their natural width (address 32, port 16, VLAN 12, MAC 48, DSCP 6, ...); `ip-src/24` keeps the network bits (24), `:bits` the low bits, `%VAR[:bits]` a variable, `<n>:<bits>` a constant, `bytes <offset|%VAR> <1-8>` packet bytes, any other `get` field its value.
* `hash <VAR> <bits | buckets N> [symmetric|reverse] [seed <n|%VAR>] <field> ...` - Any fields, IPv6 addresses (`ip6-src`, `ip6-dst`, `ip6-src/64`) included, mixed into 1-64 bits (MurmurHash3's finaliser over 64-bit words), or `buckets N` = 0..N-1 spread evenly. The same in user space: `bpfc -H`. 64 bits: never 0 for a packet that has the fields.
* Keys of IPv4 (or IPv6) fields are 0 for other packets; ports are 0 for protocols without them and for every fragment. `reverse` swaps each source/destination pair (the reply's key); `symmetric` orders the pairs, the lower first, with one decision for all (both directions one key). Neither depends on the hook.
* `unpack <%SRC> <VAR>:<bits> ...` - A packed value taken apart, the first variable from the highest bits.
* `count <MAP> [<BYTES_MAP>] <key...>` - Atomically add 1 (and the frame length to the second map) to the key's entry. A key is a list of fields (packed when they fit in 64 bits, hashed otherwise), or one `%VAR`.
* `match seen <MAP> <key...> within <time> [refresh]` - True when the key was seen less than `<time>` (`50ms`, `2s`) ago; every packet records itself, atomically (of two copies at once exactly one is seen). The window runs from the first sighting, or with `refresh` from the last.
* `match over-rate <MAP> <key...> <rate> [burst <size>]` - True for packets above the rate per key: `100/s` (burst in packets) or `10mbit` (bit/s, burst in bytes, `64k` = 64 KiB); the burst defaults to 100 ms of the rate. A lock-free GCRA policer.
* `prefix-map <MAP> [entries] [ipv6] [static]` / `match <ip-src|ip-dst|%VAR> in <MAP> [VALUE_VAR]` - A longest-prefix-match table of IPv4 (with `ipv6`: IPv6) prefixes, filled with `bpfc -w MAP 10.0.0.0/8 1` (`-x` to remove). `VALUE_VAR` gets the longest match's value.
* `prefix <MAP> <prefix> [value]` - An entry (value default 1) of a `static` prefix map. A static map holds exactly the program's `prefix` lines: they are written when the program is attached, and entries the program no longer lists are deleted.
* `transport <PROTO> <SPORT> <DPORT> <TCPFLAGS> <ICMPTYPE> <ICMPCODE> <FRAGOFF>` - Read the transport header once into seven variables (`-` skips one): the protocol (IPv6: after up to four extension headers, fragment headers included), the TCP/UDP/SCTP ports, the TCP flags, the ICMP or ICMPv6 type and code, and the fragment offset. Ports, flags and ICMP fields are 0 in a later fragment. Rules that then compare variables cost a few instructions each; the `acl` frontend is built on this.

## Routing & Forwarding
* `fib-lookup [options] [<address> | %VAR]` - Queries the kernel's routing tables (`bpf_fib_lookup`, IPv4), for the packet's destination unless an address is given. Populates `%FIB_RESULT`, `%FIB_SMAC`, `%FIB_DMAC`, `%FIB_IP_DST`, `%FIB_IFINDEX`. (`fib-lookup6` is refused for now: the IPv6 lookup does not work yet.) The address can be a 4-byte variable in host order, as `get ip-dst` gives it (`get ip-dst D; fib-lookup %D`); `%FIB_IP_DST` comes back in the same order. Options:
  * `src <address | %VAR>` - the source to look up from (default: the packet's), so `ip rule from ...` applies; a bare `src` sets `BPF_FIB_LOOKUP_SRC`.
  * `iface <iface | %VAR>` - the incoming interface (default: the packet's).
  * `output` - look up as for a locally generated packet; `direct` - the main table, skipping ip rules; `tbid <table>` - that table (direct); `skip-neigh` - do not require a resolved neighbour.
  * `flow` - IPv4: also give the packet's protocol, TCP/UDP/SCTP ports (not for fragments) and TOS, so a multipath route is chosen per flow (`fib_multipath_hash_policy=1`) the same way the kernel chooses it, and ip rules on ports, protocol or TOS apply.
  * `ports %VAR` - IPv4: use `VAR` (low 16 bits the source port, next 16 the destination port) and protocol UDP as the multipath hash input, in place of the packet's. With `fib_multipath_hash_policy=1` a different value can select a different next hop of the route, so a program can find which next hops a route has, and keep a flow on one of them: the result can only be that next hop while it is still in the route. After `flow` it replaces the ports and protocol and keeps the TOS. `ip rule` matches on ports or protocol see these values.
  * `%FIB_RESULT`: 0 success, 1 blackhole, 2 unreachable, 3 prohibit, 4 not forwarded (e.g. a local address), 5 forwarding disabled on the interface, 7 no neighbour entry (`%FIB_IFINDEX` is still set), 8 fragmentation needed.
  * The option bits used to be one off (`output` was a direct lookup, `tbid` an output one, `src <address>` was ignored); they are the kernel's now.
* `redirect <ifname | %VAR> [egress|ingress]`, `redirect-neigh` - Terminal forwarding actions. If direction is not specified, will use same direction as attached mode.
* `clone <ifname | %VAR> [egress|ingress]` - Clone packet to specified interface. If direction is not specified, will use the same direction as attached mode.
* `encap-gre ip-src <ip> ip-dst <ip> key <val>` / `decap-gre`
* `encap-mpls label <label> bos <0|1>` / `decap-mpls` - `decap-mpls` removes one label (and a pseudowire control word when one follows) and sets the EtherType to 0x86DD when IPv6 follows, 0x0800 otherwise.
* `push-vlan <vid> [pcp]` / `pop-vlan`
* `push-qinq <outer_vid> <inner_vid> [o_pcp] [i_pcp]`
* `push-eth <d_mac|%VAR> <s_mac|%VAR>` / `pop-eth` - `push-eth` puts a new Ethernet header in front of the frame; a MAC can come from a MAC variable (`get src-mac S; get dst-mac D; push-eth %S %D`, or `set val S 02:00:00:00:00:01`). `pop-eth` removes the outer Ethernet header, leaving the inner one (IP packets).

## Structural Manipulation & Checksums
* `add-bytes <offset> <len>` / `del-bytes <offset> <len>` - Insert or delete `<len>` bytes at `<offset>`, shifting the rest of the packet. `del-bytes` uses a buffer map when one can be created and falls back to an unrolled loop otherwise.
* `add-head-bytes <len>` - Add bytes at the head of the packet.
* `del-head-bytes <len>` - Remove `len` bytes (1-9000) from the head of the packet. On a device without an Ethernet header (`$L3OFF` 0: tun, raw IP, raw HDLC, ...) this is `bpf_skb_adjust_room` with no copy: skb->protocol must be IPv4/IPv6 and is kept, and if the kernel refuses, the program ends (`continue`) with the packet unchanged. Behind an Ethernet header, and in XDP, it is `del-bytes 0 <len>`.
* `add-l2-bytes <len>` / `del-l2-bytes <len>` - Insert or remove `<len>` bytes right after the Ethernet header (offset 14), for any protocol; the same as `add-bytes 14 <len>` / `del-bytes 14 <len>`. For IPv4/IPv6 packets `insert-l2` / `strip-l2` are cheaper.
* `insert-l2 <len> [ethertype]` - Insert `len` zero bytes after the Ethernet header (IPv4/IPv6 packets) and optionally set the EtherType. Headers behind it keep their place in memory, so checksum offload keeps working.
* `remove-l2 <len> [ethertype]` - The counterpart of `insert-l2`: remove `len` bytes (1-64) after the Ethernet header of an IPv4/IPv6 packet and optionally set the EtherType. skb->protocol stays IPv4/IPv6 (`strip-l2` changes it), so the packet can be grown again with `insert-l2` later.
* `strip-l2 <len> <ethertype>` - Remove `len` bytes (multiple of 4) after the Ethernet header and set the EtherType, for any protocol (`bpf_skb_adjust_room` refuses non-IP packets). No payload copy; the stack sees the new protocol directly.
* `recalc-tcp-csum [l3 [max]]`, `recalc-udp-csum [l3 [max]]` - L4 checksum recomputed from scratch via `bpf_csum_diff`: any IHL, length from the IP header, packets up to `max` bytes (default 9000). On egress, locally sent TCP/UDP packets usually still have checksum offload pending (the kernel or NIC completes the checksum after the program), so recalculate on ingress or for forwarded packets.
* `calc-csum <tcp|udp> <VAR> [l3 [max]]` - Compute the correct TCP/UDP checksum into `VAR` (host order) without changing the packet.
* `ip-frag <len> <max-input-mtu>` - Fragment IP payloads into `<len>` size fragments up to `<max-input-mtu>` input size.
* `ip-defrag` - Reassemble fragmented IP packets back into a single packet.

## Constants, Macros, Includes and Unrolled Loops
A preprocessing step runs before compilation; `bpfc -E` prints its output (plain bpfc commands). Programs that use none of these keywords and no `$` compile exactly as before.

* `const <NAME> <value>` - Defines `$NAME`. A number or constant expression is stored as a number; anything else (an address, a MAC, an interface) as text. `-s NAME=VALUE` on the command line overrides it.
* `define <NAME> [PARAM ...]` ... `end-define` - A macro, used like a command: `NAME arg1 arg2`. Parameters are `$PARAM` in the body. A macro body sees only its parameters and consts; `$UNIQUE` is a number unique to each use (for labels). Macro names may contain `-` but may not be bpfc commands.
* `name <text>` - The program's name for people (up to 64 bytes): bpfcd records it, `bpfcctl status` shows it in a NAME column, and the REST API's JSON has it as `"name"`. No code is generated (`bpfc -I` prints it as `BPFC_NAME <text>`), and the filter and kernel program names (`-n`) do not change. `$` substitution applies (`name guard on $IFNAME`). The file being compiled wins over files it includes; two different names at the same level are an error.
* `include <file>` - Reads a file once (later includes of the same file are skipped). Relative names are looked up next to the including file, then in `-L` directories, then in `/etc/bpfc/include`. World-writable files are refused.
* `repeat <count> [as I]` ... `end-repeat` - The body is copied `count` times (0-4096) with `$I` = 0, 1, ...: straight-line code with no backward jump, so it loads on any kernel and needs no loop support from the verifier.
* `repeat %VAR max <count> [as I]` ... `end-repeat` - The same, but stops once `%VAR <= $I`, so it runs `%VAR` times, at most `count`. `%VAR` is checked before each copy.
* `break-repeat` / `next-repeat` - Leave the innermost repeat / skip to its next copy (a forward jump).
* `when <expr>` ... [`otherwise` ...] `end-when` - Keep one branch, decided at compile time. `defined(NAME)` tests for a const; `when <word> == <word>` (or `!=`) compares text when a side is not a number, e.g. `when $IFKIND == gre`.
* `$IFNAME`, `$IFINDEX`, `$IFTYPE`, `$IFKIND`, `$IFMAC` - The `-i` interface's name, index, device type (ARPHRD), kind (as for `dev-kind`) and MAC address, so one file can serve many interfaces (bpfcd's `%all%`): `set map CNT_$IFNAME 1 1`. `-s` overrides them.
* `$L3OFF` - Where the IP header starts: 14 behind an Ethernet header, 0 on devices whose packets start with it (device types none, GRE, IP6GRE, IPIP, IPv6 tunnel, SIT, raw IP, PPP, raw HDLC: tun, wireguard, gre, ipip, sit, generic HDLC in `hdlc` mode, ...). bpfc reads every IP and L4 field from there by itself; `match ip`/`ip6`/`tcp`/... check the IP version instead of the EtherType; Ethernet fields and commands (MACs, `eth-proto`, VLAN, ARP, MPLS, push/pop-eth, encap/decap, strip/insert-l2, fib-lookup, ip-frag) are an error. Raw offsets (`get bytes`, `add-bytes`, `xor-packet`, ...) are frame offsets, so write them as `$(L3OFF + 9)` in a program for both kinds of device. Set by `-i`, or `-s L3OFF=0`.
* `depends <file>` - The program also depends on `file`: `bpfc -M` lists it, so bpfcd reinstalls the program when it changes. For frontends, whose input is more than the one file.
* `meta <text>` - A line for bpfcd and bpfcctl (`bpfc -I` prints `BPFC_META <text>`); generates no code. The `acl` frontend describes each entry and its counter this way.
* `option on-failure keep|remove` - For bpfcd: when a new version of this program fails, keep the running one (the default) or remove it.
* `$NAME`, `$(expr)`, `$$` - Substitution anywhere in a command, constant arithmetic (C operators and precedence on 64-bit integers; `>>` is logical), and a literal `$`. Names inside `$( )` need no `$`. A name runs until the first character that is not a letter, digit or `_`: write `$(I)_x`, not `$I_x`.

```
include fec-lib.bpfc;                   # const SHIM 8; define read-word ...
const WORDS 4;
decl W 4;
decl N 4;
get bytes 16 2 N;
repeat %N max $WORDS as I;
  get bytes $(14 + $SHIM + I*4) 4 W;
  match val %W eq 0;
    break-repeat;
  end-match;
  calc-map add WORDS $I %W;
end-repeat
```

Each copy is real code: a 250-instruction body repeated 32 times is 8,000 instructions (bpfc allows 32,768; the kernel's limit is on instructions the verifier processes, 1,000,000). Repeats suit short bodies and small counts; for long runtime loops see [Runtime loops and jumps](#runtime-loops-and-jumps).

## Runtime loops and jumps
Loops that run at run time, rather than being unrolled by `repeat`, need kernel 5.3+ (bounded loops), and the verifier must be able to see that they end.
* `start-loop` ... `loop <VAR>` - Jump back to `start-loop` while `VAR` is not zero.
* `set-reg-loop <n | %VAR>`, `dec-reg-loop`, `loop-reg` - The same with the loop register: set it, decrement it, and jump back to `start-loop` while it is not zero.
* `label <NAME>` / `goto <NAME>` - Jump to a label: forward, or back for a loop the verifier can bound. Inside a `define`, use `$UNIQUE` in label names so each use of the macro gets its own.

## Diagnostics and logging
* `debug-log <string>` - Writes to `/sys/kernel/debug/tracing/trace_pipe`.
* `ringbuf-map <MAP> [bytes]` - Declare a ring buffer (default 262144 bytes, a power of two; kernel 5.8+) for `log`.
* `log <MAP> <id | %VAR> [bytes]` - Put one record in the ring buffer: the time (ns, CLOCK_MONOTONIC, 8 bytes), the id (8), the interface index (4), the packet length (4), then the first `bytes` (default 96, a multiple of 8 up to 256) of the frame, zero padded. A full buffer drops the record. Rate-limit it (`match seen`) for anything but rare events. `bpfcctl log` reads the ACL frontend's records this way.
