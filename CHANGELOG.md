# Changelog

## 0.2.0 (unreleased)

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
- New `fields` suite: every packet and skb field checked by what programs
  compute, about 1,200 checks.
- New `values` suite.
- Fixed tests that failed at random:
  - flow-examples rate bursts;
  - `match icmp6` in `keys` on hosts with IPv6;
  - the `fields` and `values` suites on hosts with IPv6.
