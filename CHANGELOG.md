# Changelog

## Unreleased

- **Dataplane: capability negotiation** (generator version 5). The two ends
  exchange CAPS frames and use a feature in a direction only when the sender
  sends it and the receiver accepts it. Each end sets, per feature, what it
  sends (`shim-out`, `int-out`, `fec-out`, `arq-out`, `probe-out`) and what
  it accepts (`shim-in` ... `train-in`, `compress-in`), also at runtime with
  `bpfc-dataplane-status set`. Until the peer answers, traffic goes out
  plain, so the two ends can be deployed one at a time. `bpfcctl check`
  upgrades version 4 programs; an upgraded end sends plain until its peer
  runs version 5 too.
- **Dataplane: payload compression** (`compress-out on|survey`). Packets that
  shrink by `compress-min-bytes` and `compress-min-pct` are sent as IPComp
  (protocol 108, a private CPI); ESP, AH and the ports of TLS, SSH, QUIC,
  IKE, OpenVPN and WireGuard are never tried, nor are flows that keep not
  compressing. Compression pauses above `compress-max-rate` (8 Mbit/s). Needs
  `bpf_loop` and the BPF JIT; the generator checks and leaves it out with a
  warning otherwise.
- **`lz-compress` and `lz-decompress`**: LZ77 compression of a buffer-map
  entry in a `bpf_loop`. Programs with loop bodies are loaded with BTF
  function information.

- **Vim and Neovim support for `.bpfc` files:** coloring, indenting and
  syntax checking. `:BpfcCheck` also runs the compiler. The `bpfc` package
  installs it for every user; on OpenWrt it is a package of its own,
  `bpfc-vim`. The settings are described at the top of
  [dist/vim/bpfc.vim](dist/vim/bpfc.vim).

## 0.2.0 (2026-12-18)

0.2.0 changes what some bpfc programs mean, and refuses some that 0.1.x
accepted. When you upgrade, the packages run `bpfcctl check`. It regenerates
the linkcap and dataplane programs and recompiles every program, then lists
any that fail or warn. A program that no longer compiles keeps running its
0.1.x version until you fix it (see [Upgrading](INSTALL.md#upgrading)).

### Incompatible changes

**Byte order.**
- **Variables hold host-order numbers**, and every command converts at the
  packet. `get` and `set` of a packet field into a variable wider than the
  field used to swap the bytes at the variable's width. For example,
  `decl P 4; get tcp-src P` gave the port shifted left by 16. Programs that
  undid this with `calc bswap` now reverse a correct value. bpfc warns about
  a `calc bswap` on a field value that `get` stored.
- **`calc hton` and `calc ntoh` are removed** (a compile error).
- **`set bytes %VAR`** writes the number in network order.
- **MACs are 48-bit numbers**, the first byte highest.
  - This covers `get src-mac`, `dst-mac`, `arp-sha` and `arp-tha`, as well
    as `%FIB_SMAC` and `%FIB_DMAC`.
  - `set val` and `if` take MAC literals, and `decl M 6` declares a MAC
    variable.
  - Before, a MAC variable held its packet bytes, which read as a reversed
    number.

**Matches and comparisons.**
- **`match tcp-src|tcp-dst|udp-src|udp-dst|dst-mac|src-mac|arp-sha|arp-tha %VAR`**
  compares with the variable. It used to match port 0 or MAC 00:00:00:00:00:00.
- **Variables of different sizes compare as the numbers they hold.**
  - This applies to `if`, `match val` and `match <field> %VAR`.
  - A 16-byte variable in a comparison is an error; compare it 8 bytes at a
    time with slices.
- **An 8-byte variable compared with a constant of 0x80000000 or more** now
  matches when equal. It never did before.

**Protocols.**
- **`tcp-src`, `tcp-dst`, `udp-src`, `udp-dst`, `icmp-type` and `tcp-flags`**
  only act on their own protocol over IPv4, and never on a later fragment.
  This applies to `get`, `match` and `set`.
- `match tcp-dst 53` no longer matches UDP DNS.
- `set icmp-type` and `set tcp-*` no longer write into packets of other
  protocols.

**Syntax.**
- **Every command takes an exact number of words.** A forgotten `;` is now
  an error instead of two commands silently merged into one.
- **`#` and `//` comment out the rest of the line.** On the command line,
  `#` used to end at the next `;`.

**New compile errors.** Each says what to change:
- `get` into a declared variable smaller than the field;
- `get ip6-src|ip6-dst` into a variable under 16 bytes;
- `set val` with a constant that does not fit the variable;
- anything that is not a number (`abc`, `12abc`, `10.1.2.3`) where a number
  goes;
- a second `else` in a block;
- a command after an if/else whose two branches both end the packet;
- declaring a name again with another size;
- `free` of a name that is not declared;
- a variable name that is not a letter or `_` followed by letters, digits
  or `_`;
- `calc div` or `calc mod` by a constant 0, and a shift by 64 or more.

**New warnings.**
- `end-if` closing a `match` block, or `end-match` closing an `if`.
- `set val` from a wider variable. Write `%W[-N:]` to keep the low bytes on
  purpose.
- `calc bswap` on a field value that `get` stored.

**flowmon.**
- **A flow is the innermost IPv4 header**, found behind VLAN tags, PPPoE
  (with RFC 5578 in-band credits), PPP, MPLS and pseudowires, GRE, VXLAN,
  Geneve, IP-in-IP, L2TP, GTP-U and more. The stack of layers is part of the
  flow, so the same inner flow plain and inside GRE is two flows. A GRE or
  VXLAN tunnel used to be one flow of its outer addresses. `-s FM_DECAP=0`
  keeps the old view.
- The flow key is now a hash of the inner 5-tuple, TOS, ICMP type and
  encapsulation, so existing flows start new entries after the upgrade.
- The program needs `encap.bpfc` from `/etc/bpfc/include` (the
  bpfc-programs package installs it); run from the source tree, pass
  `-L programs/flowmon/include`.

**Generated programs.**
- **linkcap and dataplane programs from 0.1.x are regenerated** with the
  same settings. linkcap deletes its maps (their MAC keys changed form);
  dataplane keeps its maps.
- Copies of the portscan-guard example, or of the XDP `router` and
  `mss-clamp` examples, made from 0.1.x need to be copied again: they use
  `calc hton`.

### New
- Byte slices: `set val B %A[1:3]`, `set val A[0:2] 0xffff`, and slices in
  `if`, `match val` and `match <field> %VAR`. Negative indexes count from the
  end, and every index is checked when compiling.
- The comparison operators `==`, `!=`, `<`, `>`, `<=` and `>=`.
- `calc <VAR> = <expression>`: arithmetic at run time with C's operators
  and precedence, parentheses, bitwise and logical operators, comparisons and
  `?:` (`calc X = 10 * (X + Y) / 2`). Operands are variables, slices, numbers,
  MACs and IPv4 addresses, and the destination can be a slice. Constant parts
  are folded when compiling, and `calc X = X + 3` is the same code as
  `calc add X 3`.
- MAC literals, and MAC variables as numbers.
- Compile errors name the file and line, inside includes and macros too.
- A program bpfc compiles with warnings is installed, with the first
  warning as its status note. `bpfcctl reload` lists such programs and
  `bpfcctl show` prints the warnings.
- `bpfcctl check`, run by the package hooks after an upgrade.
- `bpfc-dataplane-gen --upgrade` (generator version 4).
- The portscan guard tracks UDP connections in reverse and has a
  configurable prefix length.
- `set len` is documented: it trims or extends the packet.
- A program may use 64 maps (the kernel's limit), up from 16.
- `encap.bpfc` (in `/etc/bpfc/include`): `encap-ip4 OFF ENC` finds the
  innermost IPv4 header behind any stack of common layer 2-4
  encapsulations and records the stack, for any program to use.
- New package `bpfc-flowmon` (architecture-specific): flowmon, flowmon-dns,
  `encap.bpfc` and `bpfc-flows` leave `bpfc-programs`, which recommends it. The programs are installed in
  `/usr/share/bpfc/flowmon/`, and the new `bpfc-flowmon-setup` (POSIX sh)
  installs them for bpfcd: `install [TARGET...]` (an interface, `%all%` or
  `%<kind>%`) writes files in interfaces.d that hold the settings
  (`--set FM_FLOWS=50000`) and include the programs, so an upgrade updates
  the programs and keeps the settings; `remove` and `status`. It won't
  replace another program at its index without `--force` (and `remove`
  puts that one back), and reports programs that take precedence.
  `make install-flowmon`; the Makefile's `SEPARATE_PROGRAMS` gives a
  program a package of its own, and `programs/<name>/share/` goes to
  `/usr/share/bpfc/<name>/`.
- Flows for users who aren't root: `bpfc-flows --snapshot DIR [--every
  SEC] [--group NAME]` (root) writes the raw maps, interface names and
  clock to DIR/snapshot, replaced in one step, readable by the group only
  (0750/0640; a link, someone else's directory or one others can write to
  is refused). `bpfc-flows-snapshot.service` (and `@<netns>`; OpenRC on
  Alpine) runs it every 5 s into /run/bpfc-flows for the new `bpfc-view`
  group. `--from PATH` reads one; a user who isn't root reads
  /run/bpfc-flows by default, with the rates kept in their own state
  (reading the same snapshot again keeps the previous rates; `-w` redraws
  on a new one). The table shows the snapshot's age.
- bpfc-flows warns when the flowmon program running is older than it (no
  FM_RMETA map) instead of showing every flow as one-way.
- flowmon's and encap.bpfc's settings are defaults (`when !defined`), so a
  const defined before the include sets them.
- portscan-guard's examples moved from index 10 to 30: at 10 an
  interface's guard took flowmon's place there (an interface's own file
  wins over `%all%`). Installed copies keep working at 10; move them to 30
  to run both.
- flowmon: the TOS byte and the ICMP type are no longer part of a flow, so
  both directions of a connection with different DSCP, and a ping's
  requests and replies, are one flow (pings are told apart by their
  identifier). Each direction keeps its last DSCP and ICMP type (new map
  FM_RMETA). `bpfc-flows` shows PORT/TYPE (`sport/dport`, or `8/0`) in
  place of SPORT and DPORT/TYPE, and DSCP each way (`EF/0`); `--json`/`--csv`
  add `rev_tos`, `rev_dscp`, `rev_dscp_name`, `rev_icmp_type` and
  `icmp_id`. The `dscp=` and `icmp=` filters match either direction.
- `bpfc-flows --filter interface=NAME` (in or out; `*` and `?` wildcards,
  or an ifindex) and `--filter address=A.B.C.D[/len]` (source or
  destination; `/32` without a length; two of them select the flows between
  two subnets).
- flowmon-dns (`20.bpfc` next to flowmon): DNS names for flows. From DNS
  responses on port 53 (UDP and TCP, inside encapsulations) to queries the
  host saw, it records each A record's address with the name asked for and
  the canonical name (end of the CNAME chain). `bpfc-flows --dns` shows
  names in SRC/DST, `--dns-details` adds the canonical name, `--filter
  name=`; `--json`/`--csv` always carry `src_name`, `dst_name`,
  `src_cname` and `dst_cname`.
- `bpfc -B <map>[@<offset>:<length>]` prints shared buffer map entries for
  keys read from standard input, as hex, for scripts.
- flowmon reads the flow inside encapsulations (see Incompatible changes),
  and `bpfc-flows` shows the layers in a new ENCAP column (`encap` in
  `--json`/`--csv`), with `--filter encap=gre|none` and `--sort encap`.
- Raw HDLC interfaces (generic HDLC in `hdlc` mode, device type 518) start
  with the IP header: `$L3OFF` is 0 on them, as on tun or PPP.
- `del-head-bytes <len>`, the counterpart of `add-head-bytes`: on devices
  without an Ethernet header it removes bytes at the front without copying
  the packet (`bpf_skb_adjust_room`).

### Fixed
- `get` of a field into a variable wider than the field (see Byte order).
- `get ip6-src|ip6-dst` into a small variable overwrote the variable declared
  before it.
- `if …; else; else; end-if` ran both the first branch and the second
  `else`.
- `fib-lookup` with two addresses silently used the last one.
- `get flow-key` with a bad mode was accepted.
- `debug-log` kept only the first word of its message.

### Tests
- flowmon-dns: A records, CNAME chains (written out and compressed), TCP,
  GRE, a response without its query, a long name, most recent answer,
  `--dns`, `--dns-details`, the name filter and CSV/JSON fields.
- flowmon: about 30 encapsulations and combinations sent through a packet
  socket on lo, each checked for its inner flow and ENCAP; TCP tracking
  inside GRE; the outer flow for an unknown GRE payload, an outer fragment
  and a walk deeper than `ENCAP_DEPTH`.
- New `fields` suite: every packet and skb field checked by what programs
  compute, about 1,200 checks.
- New `values` suite.
- `calc` expressions: 34 `values` checks (precedence, unsigned division and
  shifts, division by a variable 0, slices, MAC and IPv4 operands, register
  spills) and 45 `compile` checks (errors, warnings and code identical to
  `calc <op>`).
- Fixed tests that failed at random:
  - flow-examples rate bursts;
  - `match icmp6` in `keys` on hosts with IPv6;
  - the `fields` and `values` suites on hosts with IPv6.
