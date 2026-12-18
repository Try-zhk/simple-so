#!/bin/sh
# SIGILL gate: cgo signal-path functions must contain zero VEX-encoded
# instructions. A gcc-vectorised memset (vpxor/vmovdqu) in
# x_cgo_sigaction runs at dlopen time, before any CPUID guard, and
# SIGILLs (exit 132) on AVX-less machines. VEX encoding is defined by
# first opcode byte 0xc4/0xc5 in 64-bit mode -- judge by encoding,
# not mnemonic spelling. Exit: 0 clean, 1 VEX found, 2 gate blind
# (missing file/function/tool) -- blind is failure, never a pass.
set -eu
FILE=${1:?usage: gate_cgo_avx.sh <elf>}
[ -f "$FILE" ] || { echo "gate blind: no such file $FILE" >&2; exit 2; }
command -v objdump >/dev/null 2>&1 || { echo "gate blind: objdump missing" >&2; exit 2; }
objdump -d "$FILE" > /tmp/.gate_objdump.$$ 2>/dev/null || { echo "gate blind: objdump failed on $FILE" >&2; exit 2; }
set +e
python3 - /tmp/.gate_objdump.$$ <<'EOF'
import re, sys
path = sys.argv[1]
func_re = re.compile(r'^[0-9a-f]+ <([^>]+)>:')
insn_re = re.compile(r'^\s*[0-9a-f]+:\t((?:[0-9a-f]{2} )+)\s*\t(.*)$')
target = re.compile(r'cgo_sigaction|cgo_signal|cgo_trampoline')
cur, checked, vex, total_vex = None, 0, [], 0
for line in open(path, errors='replace'):
    m = func_re.match(line)
    if m:
        cur = m.group(1)
        if target.search(cur):
            checked += 1
        continue
    m = insn_re.match(line)
    if not m:
        continue
    first = m.group(1).split()[0]
    if first in ('c4', 'c5'):
        total_vex += 1
        if cur and target.search(cur):
            vex.append((cur, line.strip()))
if checked == 0:
    print('gate blind: no cgo signal functions found (stripped?)', file=sys.stderr)
    sys.exit(2)
if vex:
    print(f'FAIL: {len(vex)} VEX instructions in cgo signal path:', file=sys.stderr)
    for fn, ins in vex[:20]:
        print(f'  {fn}: {ins}', file=sys.stderr)
    sys.exit(1)
print(f'clean: 0 VEX instructions in cgo signal path ({checked} functions checked; whole-file VEX total {total_vex}, observation only)')
EOF
rc=$?
rm -f /tmp/.gate_objdump.$$
exit $rc
