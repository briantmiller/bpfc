" bpfc.vim - syntax coloring, indenting and syntax checking for .bpfc files
" Language:  bpfc (https://github.com/briantmiller/bpfc), as of 0.2.0
" Needs:     Vim 8.2 or later, or Neovim. No plugins or other languages.
"
" Install:   the bpfc package installs it for every user of Vim and Neovim (on
"            OpenWrt, the bpfc-vim package). Otherwise copy this one file to
"            ~/.vim/plugin/bpfc.vim (Neovim: ~/.config/nvim/plugin/bpfc.vim).
"            The colors need "syntax on" in your vimrc.
"
" Coloring   Commands, fields, %VARS, $CONSTS, numbers, addresses, macros.
"            In red: a field that get, set or match does not take, a word
"            after a command that takes none, and a command that starts while
"            the one above still lacks its ';'.
"
" Indenting  As you type, and with = (gg=G for the whole file). 2 spaces per
"            block: match, if, when, repeat, define, start-loop. Several blocks
"            opened on one line indent once: "match ip; match tcp;".
"
" Checking   A built-in check runs when a file is opened or written and when
"            you leave insert mode. It marks lines with E> and W>, shows the
"            message when the cursor is on the line, and fills the location
"            list (:lopen, :lnext). It checks missing ';', unknown commands
"            and fields, the number of words, blocks, commands that can never
"            run, macro calls, the values of fields and unknown %VARS.
"
"  :BpfcCheck  The built-in check, then the real compiler (bpfc -T) on the
"            file as saved. bpfc stops at its first error. It needs root to
"            create maps and run the kernel verifier; without it, you are told
"            how far the check got. Nothing is attached.
"            In .../interfaces.d/<if>/<ingress|egress>/, it passes -i and -d.
"  :make     The compiler alone, into the quickfix list.
"
" Settings (in your vimrc, with their defaults):
"   let g:bpfc_lint = 1               " the built-in check
"   let g:bpfc_check_on_save = 0      " 1: run bpfc -T too, on every write
"   let g:bpfc_prg = 'bpfc'           " path of the compiler
"   let g:bpfc_args = []              " more options: ['-s', 'IFNAME=eth0']
"                                     " (b:bpfc_args for one buffer)
"   let g:bpfc_include_dirs = []      " searched like bpfc -L
"   let g:bpfc_indent_when = 1        " 0: do not indent inside when
"   let g:bpfc_recommended_style = 1  " 0: keep your own shiftwidth, tabs

if exists('g:loaded_bpfc') || v:version < 802 && !has('nvim')
  finish
endif
let g:loaded_bpfc = 1

let s:cpo_save = &cpo
set cpo&vim

" ---------------------------------------------------------------------------
" The language: the tables everything below uses. From bpfc.c: the word counts
" in check_word_count(), the fields in process_cmd_1().
" ---------------------------------------------------------------------------

" command: [fewest, most] words, counting the command; 99: no limit here
let s:words = {
      \ 'drop': [1,1], 'continue': [1,1], 'accept': [1,1], 'tx': [1,1], 'reclassify': [1,1],
      \ 'redirect': [2,3], 'redirect-neigh': [2,2], 'clone': [2,3],
      \ 'label': [2,2], 'goto': [2,2], 'end-match': [1,1], 'end-if': [1,1], 'else': [1,1],
      \ 'start-loop': [1,1], 'loop': [2,2], 'set-reg-loop': [2,2], 'dec-reg-loop': [1,2],
      \ 'loop-reg': [1,1], 'tcp-option': [3,4], 'fill-bytes': [4,4], 'decl': [3,3], 'free': [2,2],
      \ 'push-eth': [3,3], 'pop-eth': [1,1], 'push-vlan': [2,3], 'pop-vlan': [1,1],
      \ 'push-qinq': [3,5], 'encap-mpls': [5,5], 'decap-mpls': [1,1], 'encap-gre': [7,7],
      \ 'decap-gre': [1,1], 'add-l2-bytes': [2,2], 'del-l2-bytes': [2,2],
      \ 'add-head-bytes': [2,2], 'del-head-bytes': [2,2], 'add-bytes': [3,3], 'del-bytes': [3,3],
      \ 'recalc-tcp-csum': [1,3], 'recalc-udp-csum': [1,3], 'calc-csum': [3,5],
      \ 'ip-frag': [3,4], 'ip-defrag': [1,1], 'debug-log': [2,32],
      \ 'buffer-map': [2,3], 'shared-buffer-map': [2,4], 'array-map': [3,3], 'hash-map': [3,3],
      \ 'calc-map': [5,6], 'xor-packet': [3,5], 'xor-packet-keyed': [4,6],
      \ 'zero-buffer': [3,4], 'zero-buffer-keyed': [4,5],
      \ 'strip-l2': [3,3], 'insert-l2': [2,3], 'remove-l2': [2,3],
      \ 'save-packet': [3,5], 'save-packet-keyed': [4,6], 'lz-compress': [4,5], 'lz-decompress': [4,5],
      \ 'load-packet': [3,5], 'load-packet-keyed': [4,6],
      \ 'pack': [3,32], 'hash': [4,32], 'unpack': [3,32], 'count': [3,32], 'log': [3,4],
      \ 'transport': [8,8], 'prefix-map': [2,5], 'prefix': [3,4], 'ringbuf-map': [2,3],
      \ 'fib-lookup': [1,32], 'get': [3,5], 'set': [3,5], 'calc': [3,99],
      \ 'match': [2,32], 'if': [2,32],
      \ 'include': [2,2], 'const': [3,99], 'define': [2,99], 'end-define': [1,99],
      \ 'repeat': [2,99], 'end-repeat': [1,99], 'break-repeat': [1,1], 'next-repeat': [1,1],
      \ 'when': [2,99], 'otherwise': [1,99], 'end-when': [1,99],
      \ 'name': [2,99], 'depends': [2,2], 'meta': [2,99], 'option': [3,3],
      \ }

let s:terminal = ['accept', 'continue', 'drop', 'reclassify', 'redirect', 'redirect-neigh', 'tx']
let s:block = ['match', 'if', 'else', 'end-match', 'end-if']
let s:preproc = ['include', 'const', 'define', 'end-define', 'repeat', 'end-repeat',
      \ 'break-repeat', 'next-repeat', 'when', 'otherwise', 'end-when', 'name', 'depends',
      \ 'meta', 'option']
let s:jump = ['start-loop', 'loop', 'set-reg-loop', 'dec-reg-loop', 'loop-reg', 'label', 'goto']
let s:mapcmd = ['array-map', 'hash-map', 'buffer-map', 'shared-buffer-map', 'prefix-map',
      \ 'ringbuf-map']

" Command names a macro may take (bpfc does not reserve them)
let s:not_reserved = ['pack', 'hash', 'unpack', 'count', 'log', 'transport', 'prefix',
      \ 'prefix-map', 'ringbuf-map']

let s:rw = split('dst-mac src-mac eth-proto vlan-id arp-htype arp-ptype arp-hlen arp-plen'
      \ . ' arp-oper arp-sha arp-spa arp-tha arp-tpa mpls-label mpls-bos ip-src ip-dst ip-tos'
      \ . ' ip-proto ip-len ip-frag dscp ecn ip6-src ip6-dst ip6-proto ip6-tclass ip6-flow'
      \ . ' tcp-src tcp-dst udp-src udp-dst src-port dst-port icmp-type skb-mark skb-priority'
      \ . ' skb-hash skb-cb protocol len queue')
let s:ro = split('gre-proto gre-key skb-ifindex skb-ingress gso-segs dev-type tcp-flags')
let s:getonly = split('ip-ttl ip-ident icmp-code icmp-id tcp-seq tcp-ack tcp-win tcp-hlen'
      \ . ' l4-off payload-off payload-len l4-proto frag-off flow-key time random cpu')
let s:shorthand = split('ip ip6 arp mpls icmp icmp6 gre tcp udp igmp ospf pim esp rsvp l2tp'
      \ . ' vlan qinq ip-df ip-ndf ip-mf')
let s:getf = s:rw + s:ro + s:getonly + ['tstamp', 'data', 'bytes', 'map']
let s:setf = s:rw + ['tstamp', 'data', 'bytes', 'map', 'val']
let s:matchf = s:rw + s:ro + ['ip-frag-off', 'dev-kind', 'host', 'net', 'port', 'val', 'seen',
      \ 'over-rate']
let s:calcop = split('add sub mul div mod or and xor lsh rsh not bswap')
let s:cmpop = split('eq ne lt gt le ge seq-lt seq-le seq-gt seq-ge == != < > <= >=')

" What a value of set and match must look like: the largest number, or a kind.
" From field_kinds[] in bpfc.c.
let s:ranged = ['tcp-src', 'tcp-dst', 'udp-src', 'udp-dst', 'src-port', 'dst-port', 'port',
      \ 'vlan-id']
let s:kinds = {'ip-src': 'ip', 'ip-dst': 'ip', 'arp-spa': 'ip', 'arp-tpa': 'ip',
      \ 'src-mac': 'mac', 'dst-mac': 'mac', 'arp-sha': 'mac', 'arp-tha': 'mac',
      \ 'mpls-bos': 1, 'vlan-id': 4095, 'ip-frag-off': 8191,
      \ 'mpls-label': 1048575, 'ip6-flow': 1048575}
for s:f in split('ip-tos ip-proto ip6-proto ip6-tclass icmp-type arp-hlen arp-plen')
  let s:kinds[s:f] = 255
endfor
for s:f in split('eth-proto ip-len ip-frag arp-htype arp-ptype arp-oper protocol queue gso-segs'
      \ . ' dev-type tcp-src tcp-dst udp-src udp-dst src-port dst-port port')
  let s:kinds[s:f] = 65535
endfor
unlet s:f

" Blocks: what opens one, and what each closing word closes
let s:opens = {'match': 'match', 'if': 'if', 'when': 'when', 'repeat': 'repeat',
      \ 'define': 'define', 'start-loop': 'loop'}
let s:closes = {'end-match': 'match', 'end-if': 'if', 'end-when': 'when',
      \ 'end-repeat': 'repeat', 'end-define': 'define', 'loop': 'loop', 'loop-reg': 'loop'}

" A word that starts a line and is one of these starts a command, so the
" command above lacks its ';'. ip-frag is left out: it is also a field, which
" may continue a pack or hash.
let s:starters = filter(copy(s:words), 'v:key !=# "ip-frag"')

" ---------------------------------------------------------------------------
" Reading the text: comments, commands, words
" ---------------------------------------------------------------------------

" A line without its comment. As in bpfc, # or // starts one at the start of a
" word and outside double quotes.
function! s:Strip(line) abort
  if a:line !~# '#\|//'
    return a:line
  endif
  let quoted = 0
  let n = len(a:line)
  let i = 0
  while i < n
    let c = a:line[i]
    if c ==# '"'
      let quoted = !quoted
    elseif !quoted && (c ==# '#' || a:line[i : i + 1] ==# '//')
          \ && (i == 0 || a:line[i - 1] =~# '[ \t;]')
      return strpart(a:line, 0, i)
    endif
    let i += 1
  endwhile
  return a:line
endfunction

" The commands in a list of lines: [line, column, text, lacks its ';']. A
" newline inside a command stays in its text, which is how s:Pos() finds words.
function! s:Commands(lines) abort
  let cmds = []
  let cur = []                          " the command being read, if any
  let lnum = 0
  for raw in a:lines
    let lnum += 1
    let line = s:Strip(raw)
    if line !~# '[^ \t\r]'
      if !empty(cur) | let cur[2] .= "\n" . line | endif
      continue
    endif
    let col = 0
    let first = 1
    for part in split(line, ';', 1)
      if !first
        " the ';' in front of this part ends the command
        if !empty(cur) | call add(cmds, cur) | endif
        let cur = []
      elseif !empty(cur)
        if has_key(s:starters, matchstr(part, '^[ \t]*\zs[^ \t\r]\+'))
          let cur[3] = 1
          call add(cmds, cur)
          let cur = []
        else
          let cur[2] .= "\n" . part
        endif
      endif
      if empty(cur)
        let start = match(part, '[^ \t\r]')
        if start >= 0
          let cur = [lnum, col + start + 1, strpart(part, start), 0]
        endif
      endif
      let col += len(part) + 1
      let first = 0
    endfor
  endfor
  if !empty(cur) | call add(cmds, cur) | endif
  return cmds
endfunction

" $(...) as one word without spaces, so that words can be counted
function! s:Fold(text) abort
  let t = a:text
  let from = 0
  while 1
    let i = stridx(t, '$(', from)
    if i < 0 | return t | endif
    let depth = 0
    let j = i + 1
    while j < len(t)
      if t[j] ==# '('
        let depth += 1
      elseif t[j] ==# ')'
        let depth -= 1
        if depth == 0 | break | endif
      endif
      let j += 1
    endwhile
    " same length, so columns stay right
    let t = strpart(t, 0, i) . '$' . repeat('_', min([j, len(t) - 1]) - i) . strpart(t, j + 1)
    let from = j + 1
  endwhile
endfunction

" [line, column] of word k (0: the command itself) of a command
function! s:Pos(cmd, k) abort
  let t = s:Fold(a:cmd[2])
  let at = match(t, '[^ \t\r\n]\@1<![^ \t\r\n]', 0, a:k + 1)
  if at <= 0 | return [a:cmd[0], a:cmd[1]] | endif
  let before = strpart(t, 0, at)
  let nl = strridx(before, "\n")
  return nl < 0 ? [a:cmd[0], a:cmd[1] + at]
        \ : [a:cmd[0] + count(before, "\n"), at - nl]
endfunction

" ---------------------------------------------------------------------------
" The built-in check
" ---------------------------------------------------------------------------

function! s:FindInclude(name, dir) abort
  let name = substitute(a:name, '^["<]\(.*\)[">]$', '\1', '')
  if name =~# '^/' | return filereadable(name) ? name : '' | endif
  for d in [a:dir] + get(g:, 'bpfc_include_dirs', []) + ['/etc/bpfc/include']
    let path = expand(d) . '/' . name
    if filereadable(path) | return path | endif
  endfor
  return ''
endfunction

" The macros of an included file (and of those it includes), read again only
" when it changes
let s:inc_cache = {}
function! s:IncludeMacros(path, seen) abort
  let key = resolve(fnamemodify(a:path, ':p'))
  if has_key(a:seen, key) | return {'macros': {}, 'missing': 0} | endif
  let a:seen[key] = 1
  let stamp = getftime(key) . ':' . getfsize(key)
  if !has_key(s:inc_cache, key) || s:inc_cache[key].stamp !=# stamp
    let r = s:Analyze(readfile(key), fnamemodify(key, ':h'), {}, 0)
    let s:inc_cache[key] = {'stamp': stamp, 'macros': r.own, 'includes': r.includes,
          \ 'missing': r.missing}
  endif
  let c = s:inc_cache[key]
  let out = {'macros': copy(c.macros), 'missing': c.missing}
  for inc in c.includes
    let r = s:IncludeMacros(inc, a:seen)
    call extend(out.macros, r.macros)
    let out.missing = out.missing || r.missing
  endfor
  return out
endfunction

" A number as bpfc reads it (decimal, 0x hex, 0 octal), or -1
function! s:Number(text) abort
  return a:text =~? '^0x\x\{1,15}$' ? str2nr(a:text, 16)
        \ : a:text =~# '^0\o\+$' ? str2nr(a:text, 8)
        \ : a:text =~# '^\%(0\|[1-9]\d\{0,17}\)$' ? str2nr(a:text) : -1
endfunction

" What is wrong with the value of set <field> or match <field>, or ''
function! s:BadValue(op, field, val) abort
  if a:val =~# '[%$]' || !has_key(s:kinds, a:field) | return '' | endif
  let kind = s:kinds[a:field]
  let what = a:op . ' ' . a:field . ": '" . a:val . "' is not "
  if kind ==# 'mac'
    return a:val =~# '^\x\{1,2}\%(:\x\{1,2}\)\{5}$' ? '' : what . 'a MAC address (aa:bb:cc:dd:ee:ff)'
  elseif kind ==# 'ip'
    let m = matchlist(a:val, '^\(\d\+\)\.\(\d\+\)\.\(\d\+\)\.\(\d\+\)\(/.\+\)\=$')
    if empty(m) || max(map(m[1:4], 'str2nr(v:val)')) > 255 || (m[5] !=# '' && a:op ==# 'set')
          \ || (m[5] =~# '^/\d\+$' && str2nr(m[5][1:]) > 32)
      return what . 'an IPv4 address' . (a:op ==# 'set' ? '' : ' or prefix')
    endif
    return ''
  endif
  let ends = [a:val]
  let range = a:op !=# 'set' && index(s:ranged, a:field) >= 0
  if range && a:val =~# '.-' | let ends = split(a:val, '-', 1) | endif
  let n = map(copy(ends), 's:Number(v:val)')
  if len(n) > 2 || min(n) < 0 || max(n) > kind || n[0] > n[-1]
    return what . 'a number ' . (range ? 'or a range low-high ' : '') . 'from 0 to ' . kind
  endif
  return ''
endfunction

" What is wrong with the words of one command: [word number, message] or []
function! s:CheckWords(w, text) abort
  let op = a:w[0]
  let t = len(a:w)
  let a1 = t > 1 ? a:w[1] : ''
  let [lo, hi] = s:words[op]
  let what = op
  if (op ==# 'get' || op ==# 'set') && t > 1 && a1[0] !=# '$'
    let what = op . ' ' . a1
    if index(op ==# 'get' ? s:getf : s:setf, a1) < 0
      if index(s:getf + s:setf + s:matchf, a1) >= 0
        return [1, op . ' does not work on ' . a1]
      endif
      return [1, op . ": unknown field '" . a1 . "'"]
    endif
    if a1 ==# 'bytes' || a1 ==# 'map'
      let lo = 5 | let hi = 5
    elseif a1 ==# 'skb-cb' || a1 ==# 'val'
      let lo = 4 | let hi = 4
    elseif a1 ==# 'flow-key'
      let lo = 3 | let hi = 4
    else
      let lo = 3 | let hi = 3
    endif
  elseif op ==# 'calc'
    if a:text =~# '^calc[ \t\n]\+[^ \t\n=]*[ \t\n]*='
      return s:CheckExpr(a:text)
    endif
    if t > 1 && a1[0] !=# '$'
      let what = 'calc ' . a1
      if a1 ==# 'hton' || a1 ==# 'ntoh'
        return [1, 'calc ' . a1 . ' was removed: variables are always in host byte order']
      elseif index(s:calcop, a1) < 0
        return [1, "calc: unknown operator '" . a1 . "' (or a missing '=': calc VAR = ...)"]
      endif
      let [lo, hi] = a1 ==# 'not' ? [3, 3] : a1 ==# 'bswap' ? [3, 4] : [4, 4]
    endif
  elseif op ==# 'match' || op ==# 'if'
    if t == 2 && a1[0] !=# '$' && index(s:shorthand, a1) < 0
      if index(s:matchf, a1) >= 0
        return [1, op . ' ' . a1 . ': missing a value']
      endif
      return [1, op . ": '" . a1 . "' is not a protocol, and nothing to compare follows"]
    elseif t > 2 && a:w[1] !~# '\$' && a:w[2] !~# '\$'
      let what = op . ' ' . a1
      if a1 ==# 'tcp-flags'
        for k in range(2, t - 1)
          if a:w[k] !~? '^\%(fin\|syn\|rst\|psh\|ack\|urg\|.*\$.*\)$'
            return [k, "match tcp-flags: unknown flag '" . a:w[k]
                  \ . "' (FIN, SYN, RST, PSH, ACK, URG)"]
          endif
        endfor
      elseif a1 ==# 'seen' || a1 ==# 'over-rate'
        let lo = 5
      elseif a:w[2] ==# 'in'
        let lo = 4 | let hi = 5
      elseif a1 ==# 'val'
        let lo = 5 | let hi = 5
        if t > 3 && a:w[3] !~# '\$' && index(s:cmpop, a:w[3]) < 0
          return [3, what . ": '" . a:w[3] . "' is not a comparison (eq ne lt gt le ge ...)"]
        endif
      elseif a1 ==# 'skb-cb'
        let lo = 4 | let hi = 4
      elseif index(s:cmpop, a:w[2]) >= 0
        let what = op . ' ... ' . a:w[2]
        let lo = 4 | let hi = 4
      elseif index(s:matchf, a1) >= 0
        let lo = 3 | let hi = 3
      elseif index(s:getf + s:setf, a1) >= 0
        return [1, op . ' does not work on ' . a1 . ': get it into a variable first']
      elseif t == 3
        return [1, op . ": unknown field '" . a1 . "'"]
      else
        return [2, op . ": '" . a:w[2] . "' is not a comparison (eq ne lt gt le ge ...)"]
      endif
    endif
  elseif op ==# 'calc-csum' && t > 1 && a1 !~# '^\%(tcp\|udp\)$\|\$'
    return [1, 'calc-csum: tcp or udp, not ' . a1]
  elseif op ==# 'option' && t == 3 && join(a:w) !~# '\$\|^option on-failure \%(keep\|remove\)$'
    return [1, 'usage: option on-failure keep|remove']
  elseif op ==# 'decl' && t == 3
    if a1 !~# '\$' && a1 !~# '^\h\w\{0,30}$'
      return [1, "decl: bad variable name '" . a1 . "' (letters, digits and _, at most 31)"]
    elseif a:w[2] !~# '\$' && a:w[2] !~# '^\%(1\|2\|4\|6\|8\|16\|0.*\)$'
      return [2, 'decl: the size is 1, 2, 4, 6, 8 or 16 bytes, not ' . a:w[2]]
    endif
  endif
  if t > hi
    return [hi, what . ": unexpected '" . a:w[hi] . "'" . (t > hi + 1 ? ' and what follows' : '')
          \ . " (a missing ';' before it?)"]
  endif
  " a const may stand for several words
  if t < lo && join(a:w) !~# '\$'
    return [t - 1, what . ': missing ' . (lo - t == 1 ? 'a word' : 'words')]
  endif
  if t == 3 && index(['set', 'match', 'if'], op) >= 0
    let m = s:BadValue(op, a1, a:w[2])
    if m !=# '' | return [2, m] | endif
  endif
  return []
endfunction

" calc VAR = expression: the parentheses and the ends. bpfc checks the rest.
function! s:CheckExpr(text) abort
  let ex = substitute(s:Fold(a:text), '^[^=]*=', '', '')
  if ex !~# '[^ \t\r\n]'
    return [0, 'calc: nothing after the =']
  elseif ex =~# '^='
    return [0, 'calc: one = to assign, == to compare']
  endif
  let depth = 0
  for c in split(substitute(ex, '[^()]', '', 'g'), '\zs')
    let depth += c ==# '(' ? 1 : -1
    if depth < 0 | return [0, "calc: a ')' without its '('"] | endif
  endfor
  if depth > 0 | return [0, "calc: missing ')'"] | endif
  if ex =~# '[-+*/<>&|^=?:]\_s*$'
    return [0, 'calc: the expression ends in an operator']
  endif
  return []
endfunction

" Checks a list of lines. Returns the issues [line, column, 'E' or 'W', text],
" the macros the lines define (own: name -> [arguments, balanced]), the files
" they include, and whether an include was not found (missing).
function! s:Analyze(lines, dir, seen, follow) abort
  let issues = []
  let own = {}
  let macros = {}                       " own and included ones
  let includes = []
  let missing = 0
  let calls = []                        " [command, words] that are not commands
  let pp = []                           " open when/repeat/define
  let blocks = []                       " open match/if: [word, line, else seen, then ends]
  let term = 0                          " the last command ended the packet
  let fuzzy = 0                         " blocks depend on a macro or a when: do not judge

  let cmds = s:Commands(a:lines)
  for cmd in cmds
    let w = split(s:Fold(cmd[2]), '[ \t\r\n]\+')
    let op = w[0]
    let here = [cmd[0], cmd[1]]

    if cmd[3]
      let [l, c] = s:Pos(cmd, len(w) - 1)
      call add(issues, [l, c, 'E', "missing ';' after '" . w[-1] . "'"])
    endif
    if op[0] ==# '$' | let term = 0 | continue | endif

    " a macro, or not a command at all
    if !has_key(s:words, op) || (has_key(macros, op) && index(s:not_reserved, op) >= 0)
      call add(calls, [cmd, w])
      if has_key(macros, op) && !macros[op][1] | let fuzzy = 1 | endif
      let term = 0
      continue
    endif

    let bad = s:CheckWords(w, cmd[2])
    if !empty(bad) && !(cmd[3] && bad[1] =~# 'missing')
      call add(issues, s:Pos(cmd, bad[0]) + ['E', bad[1]])
    endif

    " ---- the preprocessor
    if index(s:preproc, op) >= 0
      if op ==# 'include'
        let term = 0
        if len(w) == 2
          let path = w[1] =~# '\$' ? '' : s:FindInclude(w[1], a:dir)
          if path ==# ''
            let missing = 1
            if w[1] !~# '\$'
              call add(issues, s:Pos(cmd, 1) + ['W', "include file '" . w[1] . "' not found"
                    \ . ' (g:bpfc_include_dirs)'])
            endif
          else
            call add(includes, path)
            if a:follow
              let r = s:IncludeMacros(path, a:seen)
              call extend(macros, r.macros)
              let missing = missing || r.missing
            endif
          endif
        endif
      elseif op ==# 'define'
        if !empty(filter(copy(pp), 'v:val.op ==# "define"'))
          call add(issues, here + ['E', 'define inside a define'])
        endif
        if len(w) > 1 && has_key(s:words, w[1]) && index(s:not_reserved, w[1]) < 0
          call add(issues, s:Pos(cmd, 1) + ['E', "'" . w[1]
                \ . "' is a bpfc command and cannot be a macro name"])
        endif
        call add(pp, {'op': op, 'at': here, 'blocks': blocks, 'term': term, 'fuzzy': fuzzy,
              \ 'name': get(w, 1, ''), 'args': len(w) - 2})
        let [blocks, term, fuzzy] = [[], 0, 0]
      elseif op ==# 'when' || op ==# 'repeat'
        let term = op ==# 'when' ? term : 0
        call add(pp, {'op': op, 'at': here, 'blocks': deepcopy(blocks), 'term': term})
      elseif op ==# 'otherwise'
        if empty(pp) || pp[-1].op !=# 'when'
          call add(issues, here + ['E', 'otherwise without a when'])
        elseif has_key(pp[-1], 'branch')
          call add(issues, here + ['E', 'a second otherwise in the when of line ' . pp[-1].at[0]])
        else
          let pp[-1].branch = blocks
          let [blocks, term] = [deepcopy(pp[-1].blocks), pp[-1].term]
        endif
      elseif has_key(s:closes, op)
        let want = s:closes[op]
        if empty(filter(copy(pp), 'v:val.op ==# want'))
          call add(issues, here + ['E', op . ' without a ' . want])
          continue
        endif
        while pp[-1].op !=# want
          let o = remove(pp, -1)
          call add(issues, o.at + ['E', o.op . ' without end-' . o.op . ' (before the ' . op
                \ . ' of line ' . cmd[0] . ')'])
        endwhile
        let o = remove(pp, -1)
        if op ==# 'end-define'
          let balanced = empty(blocks) && !fuzzy
          let own[o.name] = [o.args, balanced]
          let macros[o.name] = own[o.name]
          let [blocks, term, fuzzy] = [o.blocks, o.term, o.fuzzy]
        elseif op ==# 'end-when'
          let b2 = get(o, 'branch', o.blocks)
          if map(copy(b2), 'v:val[0]') !=# map(copy(blocks), 'v:val[0]')
            let fuzzy = 1
          endif
          " either branch may be the one that is kept
          let term = o.term
        else
          let term = 0
        endif
      elseif (op ==# 'break-repeat' || op ==# 'next-repeat')
            \ && empty(filter(copy(pp), 'v:val.op ==# "repeat" || v:val.op ==# "define"'))
        call add(issues, here + ['E', op . ' outside a repeat'])
      endif
      continue
    endif

    " ---- match, if, else and the commands between them
    if op ==# 'end-match' || op ==# 'end-if'
      if empty(blocks)
        if !fuzzy && empty(filter(copy(pp), 'v:val.op ==# "define"'))
          call add(issues, here + ['E', op . ' without an open match or if'])
        endif
        let fuzzy = 1
        let term = 0
      else
        let b = remove(blocks, -1)
        if b[0] !=# s:closes[op] && !fuzzy
          call add(issues, here + ['W', op . ' closes the ' . b[0] . ' of line ' . b[1]
                \ . '; use end-' . b[0]])
        endif
        let term = b[2] && b[3] && term
      endif
    elseif op ==# 'else'
      if empty(blocks)
        if !fuzzy && empty(filter(copy(pp), 'v:val.op ==# "define"'))
          call add(issues, here + ['E', 'else without an open match or if'])
        endif
        let fuzzy = 1
      elseif blocks[-1][2]
        if !fuzzy
          call add(issues, here + ['E', 'a second else in the ' . blocks[-1][0] . ' of line '
                \ . blocks[-1][1]])
        endif
      else
        let blocks[-1][2] = 1
        let blocks[-1][3] = term
      endif
      let term = 0
    elseif op ==# 'label'
      let term = 0
    else
      if term && !fuzzy
        call add(issues, here + ['E', op . ' can never run: the packet has already ended'
              \ . ' (end the block first)'])
      endif
      let term = index(s:terminal, op) >= 0
      if op ==# 'match' || op ==# 'if'
        call add(blocks, [op, cmd[0], 0, 0])
      endif
    endif
  endfor

  for o in pp
    call add(issues, o.at + ['E', o.op . ' without end-' . o.op])
  endfor

  " A %VAR whose name is nowhere else, so nothing declares or sets it: a typo.
  " An included file may declare it, so only without includes. fib-lookup
  " declares the FIB_ ones.
  if a:follow && empty(includes) && !missing
    let names = {}
    for cmd in cmds
      for name in split(cmd[2], '[^[:alnum:]_%$]\+')
        let names[name] = 1
      endfor
    endfor
    for cmd in cmds
      let w = split(s:Fold(cmd[2]), '[ \t\r\n]\+')
      if index(['name', 'meta', 'debug-log', 'calc'], w[0]) >= 0 | continue | endif
      for k in range(1, len(w) - 1)
        let name = matchstr(w[k], '^%\zs\h\w*\ze\%([[:/].*\)\=$')
        if name !=# '' && name !~# '^FIB_' && !has_key(names, name)
          call add(issues, s:Pos(cmd, k) + ['W', '%' . name . ': nothing here declares or sets '
                \ . name])
        endif
      endfor
    endfor
  endif

  if a:follow
    for [cmd, w] in calls
      if has_key(macros, w[0])
        let n = macros[w[0]][0]
        if len(w) - 1 != n && w[0] !~# '\$' && (len(w) - 1 > n || join(w) !~# '\$')
          call add(issues, [cmd[0], cmd[1], 'E', 'macro ' . w[0] . ' takes ' . n . ' argument'
                \ . (n == 1 ? '' : 's') . ', not ' . (len(w) - 1)])
        endif
      elseif !missing && w[0] !~# '\$'
        call add(issues, [cmd[0], cmd[1], 'W', "'" . w[0] . "' is not a bpfc command, nor a"
              \ . ' macro defined here or in an include'])
      endif
    endfor
  endif
  return {'issues': issues, 'own': own, 'includes': includes, 'missing': missing}
endfunction

function! s:ByPosition(a, b) abort
  return a:a.lnum != a:b.lnum ? a:a.lnum - a:b.lnum : a:a.col - a:b.col
endfunction

" The built-in check of the current buffer, as location list items
function! s:Lint() abort
  let seen = {resolve(expand('%:p')): 1}
  let out = []
  for i in s:Analyze(getline(1, '$'), expand('%:p:h'), seen, 1).issues
    call add(out, {'bufnr': bufnr('%'), 'lnum': i[0], 'col': i[1], 'type': i[2], 'text': i[3]})
  endfor
  return sort(out, 's:ByPosition')
endfunction

" ---------------------------------------------------------------------------
" The compiler
" ---------------------------------------------------------------------------

let s:efm = '%EError: %f:%l: %m,%C  in macro %.%#,%EError: %m,%WWarning: %m,'
      \ . '%EFatal Compile %trror: %m,%EFailed to %m,%Z  at %f:%l: %.%#,%-G%.%#'

" bpfc's arguments, without the file
function! s:Args() abort
  let args = ['-T']
  for d in get(g:, 'bpfc_include_dirs', [])
    let args += ['-L', expand(d)]
  endfor
  let extra = get(b:, 'bpfc_args', get(g:, 'bpfc_args', []))
  let path = expand('%:p')
  let dir = path =~# '/xdp\.bpfc$' ? 'xdp' : matchstr(path, '/\zs\%(ingress\|egress\)\ze/[^/]*$')
  if dir !=# '' && index(extra, '-d') < 0
    let args += ['-d', dir]
  endif
  let ifname = matchstr(path, '/interfaces\.d/\zs[^/%]\+\ze/')
  if ifname !=# '' && index(extra, '-i') < 0 && isdirectory('/sys/class/net/' . ifname)
    let args += ['-i', ifname]
  endif
  return args + extra
endfunction

" Runs bpfc -T on the saved file. Returns [items, note].
function! s:Compile() abort
  let prg = expand(get(g:, 'bpfc_prg', 'bpfc'))
  if !executable(prg)
    return [[], prg . ' not found (g:bpfc_prg), so only the built-in check ran']
  endif
  let file = expand('%:p')
  if &modified || !filereadable(file)
    return [[], 'write the file to check it with ' . prg . ' too']
  endif
  let cmd = join(map([prg] + s:Args() + ['-f', file], 'shellescape(v:val)'))
  let out = split(system(cmd . ' 2>&1'), "\n")
  let failed = v:shell_error
  let items = []
  let note = failed ? '' : 'bpfc: OK'
  for i in getqflist({'lines': out, 'efm': s:efm}).items
    if !i.valid | continue | endif
    if i.text =~# 'Operation not permitted\|Permission denied'
      let note = i.text =~# '^kernel rejected'
            \ ? 'bpfc: compiles; the kernel verifier needs root'
            \ : 'bpfc: no error up to line ' . i.lnum . '; it needs root to create maps and go on'
      continue
    endif
    if i.text =~# '^kernel rejected'
      " the verifier's last words say why
      let log = filter(copy(out), 'v:val =~# "[^ -]" && v:val !~# "^Error: \\|REJECTION LOG"')
      let i.text .= ': ' . join(log[-3:], ' | ')
    endif
    call add(items, {'bufnr': i.bufnr ? i.bufnr : bufnr('%'), 'lnum': max([i.lnum, 1]),
          \ 'col': i.col, 'type': i.type, 'text': 'bpfc: ' . i.text})
  endfor
  if failed && empty(items) && note ==# ''
    let note = 'bpfc failed: ' . join(out[-2:], ' ')
  endif
  return [items, note]
endfunction

" ---------------------------------------------------------------------------
" Showing what was found
" ---------------------------------------------------------------------------

let s:title = 'bpfc check'

function! s:Show(items, force) abort
  let b:bpfc_messages = {}
  let buf = bufnr('%')
  if exists('*sign_place')
    call sign_unplace('bpfc', {'buffer': buf})
  endif
  for i in a:items
    if i.bufnr != buf | continue | endif
    if !has_key(b:bpfc_messages, i.lnum) || (i.type ==# 'E' && b:bpfc_messages[i.lnum][0] !=# 'E')
      let b:bpfc_messages[i.lnum] = [i.type, i.text]
      if exists('*sign_place')
        call sign_place(0, 'bpfc', i.type ==# 'W' ? 'BpfcWarning' : 'BpfcError', buf,
              \ {'lnum': i.lnum, 'priority': i.type ==# 'W' ? 10 : 11})
      endif
    endif
  endfor
  " leave a location list that something else filled alone
  let ll = getloclist(0, {'title': 0, 'size': 0})
  if a:force || ll.size == 0 || ll.title ==# s:title
    if a:force || ll.size > 0 || !empty(a:items)
      call setloclist(0, [], ll.title ==# s:title ? 'r' : ' ',
            \ {'title': s:title, 'items': a:items})
    endif
  endif
  let b:bpfc_echoed = 0
  call s:Echo()
endfunction

" The message of the cursor's line
function! s:Echo() abort
  let m = get(get(b:, 'bpfc_messages', {}), line('.'), [])
  if !empty(m)
    let text = strtrans(m[1])
    let room = max([&columns - 15, 20])
    if strchars(text) > room | let text = strcharpart(text, 0, room - 3) . '...' | endif
    execute 'echohl' m[0] ==# 'W' ? 'WarningMsg' : 'ErrorMsg'
    echo text
    echohl None
    let b:bpfc_echoed = 1
  elseif get(b:, 'bpfc_echoed', 0)
    echo ''
    let b:bpfc_echoed = 0
  endif
endfunction

function! s:AutoLint() abort
  if get(g:, 'bpfc_lint', 1) && &buftype ==# ''
    call s:Show(s:Lint(), 0)
  endif
endfunction

function! s:Check() abort
  let items = s:Lint()
  let [more, note] = s:Compile()
  " the compiler often repeats what the built-in check found on that line
  let have = {}
  for i in items
    let have[i.lnum . i.type] = 1
  endfor
  let buf = bufnr('%')
  call filter(more, 'v:val.bufnr != buf || !has_key(have, v:val.lnum . v:val.type)')
  let items = sort(items + more, 's:ByPosition')
  call s:Show(items, 1)
  let errors = len(filter(copy(items), 'v:val.type !=# "W"'))
  let warnings = len(items) - errors
  redraw
  echo (empty(items) ? 'No problems found'
        \ : errors . ' error(s), ' . warnings . ' warning(s), :lopen lists them')
        \ . (note ==# '' ? '' : '. ' . note)
endfunction

function! s:Written() abort
  if get(g:, 'bpfc_check_on_save', 0)
    call s:Check()
  else
    call s:AutoLint()
  endif
endfunction

" ---------------------------------------------------------------------------
" Indenting
" ---------------------------------------------------------------------------

" The state after a line: st.stack holds the open blocks as [word, line], and
" st.cont the line of a command that has no ';' yet (0: none).
function! s:Advance(st, lnum, text) abort
  let line = s:Strip(a:text)
  if line !~# '[^ \t\r]' | return | endif
  let first = 1
  for part in split(line, ';', 1)
    let word = matchstr(part, '^[ \t]*\zs[^ \t\r]\+')
    if !first
      let a:st.cont = 0
    elseif a:st.cont && !has_key(s:starters, word)
      let word = ''                     " more of the command above
    endif
    let first = 0
    if word ==# '' | continue | endif
    let a:st.cont = a:lnum
    if has_key(s:opens, word)
      call add(a:st.stack, [s:opens[word], a:lnum])
    elseif has_key(s:closes, word)
      call s:Pop(a:st.stack, s:closes[word])
    elseif word ==# 'else' || word ==# 'otherwise'
      let i = s:Find(a:st.stack, word ==# 'else' ? 'if' : 'when')
      if i >= 0
        " what follows is indented from this line
        let a:st.stack[i][1] = a:lnum
        if i + 1 < len(a:st.stack) | call remove(a:st.stack, i + 1, -1) | endif
      endif
    endif
  endfor
endfunction

" Where in the stack is the block that a word closes? -1: nowhere. end-if and
" end-match close either kind, but not past an open when, repeat or define.
function! s:Find(stack, kind) abort
  let i = len(a:stack) - 1
  let runtime = a:kind =~# '^\%(match\|if\|loop\)$'
  while i >= 0
    let k = a:stack[i][0]
    if k ==# a:kind || (a:kind =~# '^\%(match\|if\)$' && k =~# '^\%(match\|if\)$')
      return i
    elseif runtime && k =~# '^\%(when\|repeat\|define\)$'
      return -1
    endif
    let i -= 1
  endwhile
  return -1
endfunction

" Closes a block; returns the line that opened it, or 0
function! s:Pop(stack, kind) abort
  let i = s:Find(a:stack, a:kind)
  if i < 0 | return 0 | endif
  let lnum = a:stack[i][1]
  call remove(a:stack, i, -1)
  return lnum
endfunction

" 'indentexpr'
function! BpfcIndent(lnum) abort
  " The state in front of this line. gg=G asks line after line, so continue
  " from the last answer when the text above is still the same.
  let above = a:lnum > 1 ? getline(1, a:lnum - 1) : []
  let c = get(b:, 'bpfc_indent', {})
  if !empty(c) && len(c.above) <= len(above)
        \ && (empty(c.above) || c.above ==# above[: len(c.above) - 1])
    let st = c.st
    let from = len(c.above)
  else
    let st = {'stack': [], 'cont': 0}
    let from = 0
  endif
  for i in range(from, len(above) - 1)
    call s:Advance(st, i + 1, above[i])
  endfor
  let b:bpfc_indent = {'above': above, 'st': st}

  let line = s:Strip(getline(a:lnum))
  let word = matchstr(line, '^[ \t]*\zs[^ \t\r;]\+')
  if st.cont && !has_key(s:starters, word)
    return indent(st.cont) + 2 * shiftwidth()
  endif

  " A line that starts by closing blocks lines up with the line that opened
  " the last of them: "end-match; end-match;" closes two.
  let stack = copy(st.stack)
  let opener = 0
  for part in split(line, ';')
    let word = matchstr(part, '^[ \t]*\zs[^ \t\r]\+')
    if word ==# '' | continue | endif
    if has_key(s:closes, word)
      let l = s:Pop(stack, s:closes[word])
    elseif word ==# 'else' || word ==# 'otherwise'
      let i = s:Find(stack, word ==# 'else' ? 'if' : 'when')
      let l = i < 0 ? 0 : stack[i][1]
      if l | let opener = l | endif
      break
    else
      break
    endif
    if l | let opener = l | endif
  endfor
  if opener | return indent(opener) | endif

  if empty(st.stack) | return 0 | endif
  let [kind, l] = st.stack[-1]
  return indent(l) + (kind ==# 'when' && !get(g:, 'bpfc_indent_when', 1) ? 0 : shiftwidth())
endfunction

" ---------------------------------------------------------------------------
" Coloring
" ---------------------------------------------------------------------------

function! s:Any(words) abort
  return '\%(' . join(reverse(sort(copy(a:words))), '\|') . '\)'
endfunction

" A command, from its name to its ';', as a region: what may appear inside
" depends on the command.
function! s:Region(name, group, words, contains) abort
  execute 'syn region' a:name 'matchgroup=' . a:group
        \ 'start=/[^ \t;]\@1<!' . s:Any(a:words) . '\ze\%([ \t;]\|$\)/'
        \ 'matchgroup=bpfcDelimiter end=/;/ contains=' . a:contains
endfunction

function! s:Syntax() abort
  syn clear
  syn case match
  syn iskeyword @,48-57,_,-
  syn sync fromstart

  " ---- values
  syn match bpfcVariable contained /%\h\w*/
  syn match bpfcSlice contained /\[[^][ \t;]*\]/ contains=bpfcNumber,bpfcConst,bpfcConstExpr
  syn match bpfcNumber contained /[[:alnum:]_.-]\@1<!-\=\%(0[xX]\x\+\|\d\+\)\%([[:alnum:]_.]\)\@!/
  syn match bpfcNumber contained /[[:alnum:]_.-]\@1<!\%(0x\x\+\|\d\+\)-\%(0x\x\+\|\d\+\)\w\@!/
  syn match bpfcNumber contained /:\@1<=\d\+\w\@!/
  syn match bpfcNumber contained /[[:alnum:]_.-]\@1<!\d\+\%([num]\=s\|[kKmMgG]\|[kmgt]\=bit\|pps\|\/s\)[[:alnum:]_\/]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.-]\@1<!\d\{1,3}\%(\.\d\{1,3}\)\{3}\%(\/\d\+\)\=[[:alnum:]_.]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.:-]\@1<!\%(\x\{1,4}:\)\{1,7}\%(:\x\{1,4}\)\{1,7}\%(\/\d\+\)\=[[:alnum:]_:]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.:-]\@1<!\%(\x\{1,4}:\)\{1,7}:\%(\/\d\+\)\=[[:alnum:]_:]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.:-]\@1<!:\%(:\x\{1,4}\)\{1,7}\%(\/\d\+\)\=[[:alnum:]_:]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.:-]\@1<!\x\{1,4}\%(:\x\{1,4}\)\{7}\%(\/\d\+\)\=[[:alnum:]_:]\@!/
  syn match bpfcAddress contained /[[:alnum:]_.:-]\@1<!\x\x\%(:\x\x\)\{5}[[:alnum:]_:]\@!/
  syn match bpfcQuoted contained /"[^"]*"/ contains=bpfcConst,bpfcConstExpr
  syn match bpfcConst contained /\$\h\w*\|\$\$/
  syn region bpfcConstExpr contained matchgroup=bpfcConst start=/\$(/ end=/)/ end=/;\@=/ contains=bpfcParen,bpfcExprNumber,bpfcExprOp,bpfcConst,bpfcDefined
  syn region bpfcParen contained start=/(/ end=/)/ end=/;\@=/ contains=bpfcParen,bpfcExprNumber,bpfcExprOp,bpfcConst,bpfcDefined
  syn match bpfcExprNumber contained /[[:alnum:]_.]\@1<!\%(0[xX]\x\+\|\d\+\)[[:alnum:]_.]\@!/
  syn match bpfcExprOp contained /[-+*\/<>=!&|^~?:]/
  syn keyword bpfcDefined contained defined

  " ---- words inside commands
  execute 'syn keyword bpfcGetField contained' join(s:getf)
  execute 'syn keyword bpfcSetField contained' join(s:setf)
  execute 'syn keyword bpfcMatchField contained' join(s:matchf)
  execute 'syn keyword bpfcProtocol contained' join(s:shorthand)
  execute 'syn keyword bpfcCalcOp contained' join(s:calcop)
  syn keyword bpfcCompare contained eq ne lt gt le ge seq-lt seq-le seq-gt seq-ge in
  syn match bpfcCompare contained /[ \t]\@1<=\%([=!<>]=\|[<>]\)\ze[ \t]/
  " key fields, and the options of commands such as fib-lookup and hash
  execute 'syn keyword bpfcField contained' join(filter(s:rw + s:ro + s:getonly, 'v:val !=# "len"'))
        \ 'bytes'
  syn keyword bpfcOption contained symmetric reverse seed buckets within refresh burst static ipv6
        \ src iface output direct tbid skip-neigh flow ports key label bos ingress egress
        \ xchg add or and xor tcp udp as max keep remove on-failure
  syn match bpfcOption contained /\c[^ \t]\@1<!\%(fin\|syn\|rst\|psh\|ack\|urg\)\ze\%([ \t;]\|$\)/
  syn match bpfcOption contained /\%(\<\%(dscp\|ecn\)[ \t]\+\)\@8<=\c\%(default\|be\|le\|cs[0-7]\|af[1-4][1-3]\|va\|ef\|not-ect\|ect[01]\|ce\)\ze\%([ \t;]\|$\)/

  " ---- mistakes. A keyword wins over a match, so these show for the words
  "      that are not one of the fields or operators above.
  syn match bpfcBadGet contained /\%(\<get[ \t]\+\)\@8<=[^ \t;$#][^ \t;]*\ze[ \t;]/
  syn match bpfcBadSet contained /\%(\<set[ \t]\+\)\@8<=[^ \t;$#][^ \t;]*\ze[ \t;]/
  syn match bpfcBadMatch contained /\%(\<\%(match\|if\)[ \t]\+\)\@10<=[^ \t;$#][^ \t;]*\ze[ \t]*;/
  syn match bpfcBadCalc contained /\%(\<calc[ \t]\+\)\@9<=\h[^ \t;=\[]*\ze[ \t]\+[^ \t;=]/
  syn match bpfcExtra contained /[^ \t;]\+/
  execute 'syn match bpfcNoSemicolon contained /^[ \t]*\zs' . s:Any(keys(s:starters))
        \ . '\ze\%([ \t;]\|$\)/'

  syn cluster bpfcValue contains=bpfcVariable,bpfcSlice,bpfcNumber,bpfcAddress,bpfcQuoted,bpfcConst,bpfcConstExpr,bpfcComment,bpfcNoSemicolon

  " ---- commands. A word that is not one is a macro (the check above says
  "      when it is not).
  syn region bpfcCallRegion matchgroup=bpfcMacro start=/[^ \t;]\@1<![^ \t;$]\+/ matchgroup=bpfcDelimiter end=/;/ contains=@bpfcValue
  syn region bpfcConstCall start=/[^ \t;]\@1<!\$/ matchgroup=bpfcDelimiter end=/;/ contains=@bpfcValue

  let other = filter(keys(s:words), 'index(s:terminal + s:block + s:preproc + s:jump + s:mapcmd'
        \ . ' + ["get", "set", "calc", "debug-log"], v:val) < 0')
  let alone = filter(keys(s:words), 's:words[v:val] == [1, 1]')
  let v = '@bpfcValue'
  call s:Region('bpfcOtherRegion', 'bpfcCommand', other, v . ',bpfcField,bpfcOption')
  call s:Region('bpfcMapRegion', 'bpfcMapCommand', s:mapcmd, v . ',bpfcOption')
  call s:Region('bpfcJumpRegion', 'bpfcJump', s:jump, v)
  call s:Region('bpfcEndRegion', 'bpfcTerminal', s:terminal, v . ',bpfcOption')
  call s:Region('bpfcGetRegion', 'bpfcCommand', ['get'], v . ',bpfcBadGet,bpfcGetField,bpfcOption')
  call s:Region('bpfcSetRegion', 'bpfcCommand', ['set'], v . ',bpfcBadSet,bpfcSetField,bpfcOption')
  call s:Region('bpfcCalcRegion', 'bpfcCommand', ['calc'], v . ',bpfcBadCalc,bpfcCalcOp')
  syn region bpfcExprRegion matchgroup=bpfcCommand start=/[^ \t;]\@1<!calc\ze[ \t]\+[^ \t;=]*[ \t]*=/ matchgroup=bpfcDelimiter end=/;/ contains=bpfcVariable,bpfcSlice,bpfcExprNumber,bpfcExprOp,bpfcAddress,bpfcConst,bpfcConstExpr,bpfcComment,bpfcNoSemicolon
  call s:Region('bpfcMatchRegion', 'bpfcConditional', ['match', 'if'],
        \ v . ',bpfcBadMatch,bpfcMatchField,bpfcField,bpfcProtocol,bpfcCompare,bpfcOption')
  call s:Region('bpfcBlockRegion', 'bpfcConditional', ['else', 'end-match', 'end-if'],
        \ 'bpfcExtra,bpfcComment,bpfcNoSemicolon')
  let groups = [['bpfcTerminal', s:terminal], ['bpfcJump', s:jump],
        \ ['bpfcPreProc', ['break-repeat', 'next-repeat']], ['bpfcCommand', other]]
  for [group, words] in groups
    call s:Region('bpfcAloneRegion', group, filter(copy(words), 'index(alone, v:val) >= 0'),
          \ 'bpfcExtra,bpfcComment,bpfcNoSemicolon')
  endfor

  " ---- the preprocessor
  call s:Region('bpfcPreRegion', 'bpfcPreProc',
        \ ['repeat', 'when', 'otherwise', 'end-when', 'end-repeat', 'end-define', 'option'],
        \ v . ',bpfcExprOp,bpfcExprNumber,bpfcDefined,bpfcOption')
  call s:Region('bpfcConstRegion', 'bpfcPreProc', ['const'],
        \ v . ',bpfcConstName,bpfcField')
  syn match bpfcConstName contained /\%(\<const[ \t]\+\)\@10<=\h\w*/
  call s:Region('bpfcDefineRegion', 'bpfcPreProc', ['define'],
        \ 'bpfcMacroName,bpfcParameter,bpfcComment,bpfcNoSemicolon')
  syn match bpfcParameter contained /[^ \t;]\@1<!\h\w*/
  syn match bpfcMacroName contained /\%(\<define[ \t]\+\)\@12<=\h[[:alnum:]_-]*/
  call s:Region('bpfcTextRegion', 'bpfcPreProc', ['name', 'meta', 'include', 'depends'],
        \ 'bpfcConst,bpfcConstExpr,bpfcQuoted,bpfcComment,bpfcNoSemicolon')
  call s:Region('bpfcTextRegion', 'bpfcCommand', ['debug-log'],
        \ 'bpfcConst,bpfcConstExpr,bpfcQuoted,bpfcComment,bpfcNoSemicolon')

  " ---- comments: # and // at the start of a word. Last, so they win.
  syn match bpfcComment /[^ \t;]\@1<!\%(#\|\/\/\).*/ contains=bpfcTodo,@Spell
  syn keyword bpfcTodo contained TODO FIXME XXX NOTE

  hi def link bpfcComment     Comment
  hi def link bpfcTodo        Todo
  hi def link bpfcCommand     Statement
  hi def link bpfcMapCommand  Type
  hi def link bpfcConditional Conditional
  hi def link bpfcTerminal    Exception
  hi def link bpfcJump        Repeat
  hi def link bpfcPreProc     PreProc
  hi def link bpfcDefined     PreProc
  hi def link bpfcMacro       Function
  hi def link bpfcMacroName   Function
  hi def link bpfcParameter   Identifier
  hi def link bpfcConstName   Constant
  hi def link bpfcConst       Constant
  hi def link bpfcVariable    Identifier
  hi def link bpfcNumber      Number
  hi def link bpfcExprNumber  Number
  hi def link bpfcAddress     Number
  hi def link bpfcQuoted      String
  hi def link bpfcTextRegion  String
  hi def link bpfcField       Type
  hi def link bpfcGetField    Type
  hi def link bpfcSetField    Type
  hi def link bpfcMatchField  Type
  hi def link bpfcProtocol    Type
  hi def link bpfcCalcOp      Operator
  hi def link bpfcCompare     Operator
  hi def link bpfcExprOp      Operator
  hi def link bpfcOption      Special
  hi def link bpfcDelimiter   Delimiter
  hi def link bpfcBadGet      Error
  hi def link bpfcBadSet      Error
  hi def link bpfcBadMatch    Error
  hi def link bpfcBadCalc     Error
  hi def link bpfcExtra       Error
  hi def link bpfcNoSemicolon Error

  let b:current_syntax = 'bpfc'
endfunction

" ---------------------------------------------------------------------------
" Setting up a buffer
" ---------------------------------------------------------------------------

function! s:Setup() abort
  setlocal comments=:#,:// commentstring=#\ %s
  setlocal formatoptions-=t formatoptions+=croql
  setlocal iskeyword+=-
  setlocal suffixesadd=.bpfc
  let &l:include = '^\s*include'
  let &l:define = '^\s*\%(define\|const\)'
  if get(g:, 'bpfc_recommended_style', 1)
    setlocal expandtab shiftwidth=2 softtabstop=2
  endif
  setlocal indentexpr=BpfcIndent(v:lnum)
  setlocal indentkeys=o,O,!^F,=else,=otherwise,=end-match,=end-if,=end-when,=end-repeat,=end-define,=loop

  " % jumps between the parts of a block (matchit)
  let b:match_words = '\<\%(match\|if\)\>:\<else\>:\<end-\%(match\|if\)\>'
        \ . ',\<when\>:\<otherwise\>:\<end-when\>'
        \ . ',\<repeat\>:\<\%(break\|next\)-repeat\>:\<end-repeat\>'
        \ . ',\<define\>:\<end-define\>,\<start-loop\>:\<loop\%(-reg\)\=\>'

  " :make
  let prg = join(map([expand(get(g:, 'bpfc_prg', 'bpfc'))] + s:Args(), 'shellescape(v:val)'))
  let &l:makeprg = escape(prg, '%#') . ' -f %:p:S'
  let &l:errorformat = s:efm

  command! -buffer -bar BpfcCheck call s:Check()

  if exists('*sign_define')
    call sign_define('BpfcError', {'text': 'E>', 'texthl': 'ErrorMsg'})
    call sign_define('BpfcWarning', {'text': 'W>', 'texthl': 'WarningMsg'})
  endif
  augroup bpfcBuffer
    autocmd! * <buffer>
    autocmd BufWinEnter,InsertLeave <buffer> call s:AutoLint()
    autocmd BufWritePost <buffer> call s:Written()
    autocmd CursorMoved <buffer> call s:Echo()
  augroup END

  let b:undo_ftplugin = 'setl com< cms< fo< isk< sua< inc< def< et< sw< sts< inde< indk< mp< efm<'
        \ . ' | unlet! b:match_words b:bpfc_indent b:bpfc_messages'
        \ . ' | exe "au! bpfcBuffer * <buffer>" | silent! delcommand BpfcCheck'
        \ . ' | call sign_unplace("bpfc", {"buffer": bufnr("%")})'
endfunction

" Vim's own FileType and Syntax autocommands reset the buffer, so ours have to
" come after them, also when a vimrc has "filetype plugin on" or "syntax on"
" after loading this file: those define Vim's again in the files named below.
function! s:Hook() abort
  augroup bpfcHook
    autocmd! FileType
    autocmd! Syntax
    autocmd FileType bpfc call s:Setup()
    autocmd Syntax bpfc call s:Syntax()
  augroup END
endfunction

call s:Hook()
augroup bpfcHook
  autocmd! SourcePost
  autocmd SourcePost */syntax/synload.vim,*/ftplugin.vim,*/indent.vim call s:Hook()
augroup END

augroup bpfcDetect
  autocmd!
  autocmd BufNewFile,BufRead *.bpfc setfiletype bpfc
augroup END

" Sourced by hand while a .bpfc file is already open
if !has('vim_starting') && expand('%:e') ==# 'bpfc' && &filetype !=# 'bpfc'
  setfiletype bpfc
  call s:AutoLint()
endif

let &cpo = s:cpo_save
unlet s:cpo_save
