#!/usr/bin/env bash
# gate_cgo_avx.sh -- the SIGILL gate: a Go c-shared module must carry no
# VEX-encoded instruction in its cgo signal path.
#
#   bash tools/gate_cgo_avx.sh <x86 .so>
#   exit 0  clean            exit 1  VEX found in the cgo signal path
#   exit 2  gate blind (objdump cannot read the file, or no cgo signal
#           function was found -- a stripped file, a non-Go file, or the
#           wrong architecture)
#
#   bash tools/gate_cgo_avx.sh --expect-stripped <x86 .so>
#   exit 0  the file is stripped (.symtab gone) and still exports rt0
#           through .dynsym -- i.e. it is the shipped artifact, not a
#           development build that kept its symbol table
#   exit 1  symbols are still present (the strip step did not run, or ran
#           on a different file)
#   exit 2  not the artifact at all (unreadable, not an ELF, or no rt0 in
#           .dynsym)
#
# The stripped mode is the post-strip check build.sh runs after `strip`:
# the SIGILL gate above is blind on a stripped file by design (it needs the
# symbol table to find x_cgo_sigaction), so "gate passed" after stripping
# would prove nothing -- this mode proves the opposite property instead,
# that the symbol table is actually gone.
#
# Why only the signal path, not the whole file: a VEX instruction is only
# fatal when it runs before any CPUID check, and the C signal handler
# (x_cgo_sigaction) is exactly that -- the Go runtime installs signal handlers
# at load time, and a gcc-vectorised memset there (vpxor, vmovdqu, ...) fires
# before any Go code runs. Vector code behind a CPUID check (klauspost,
# x/crypto, ...) is fine and must not fail the build.
#
# Why the first opcode byte, not the mnemonic: objdump prints
# "address: <bytes> <mnemonic>"; $2 is the first opcode byte, never the
# mnemonic, so `$2 ~ /^v[a-z]/` (what main.yml used to do) can never match
# and the gate silently passed everything -- including the old broken fetch
# module (14-15 VEX instructions in x_cgo_sigaction). In 64-bit mode the
# bytes 0xc4/0xc5 as the first opcode byte are VEX prefixes by definition
# (LES/LDS do not exist in 64-bit mode), so "first byte is c4 or c5" is the
# definition of "VEX-encoded", not a heuristic. It also catches VEX-encoded
# instructions whose mnemonic does not start with v (BMI2 `shlx`, one extra
# hit in the old broken module) and does not misfire on `verr`/`verw`
# (0f-prefixed system instructions, not VEX). The extra "has a mnemonic"
# condition skips continuation lines, where $2 is a mid-instruction byte
# rather than an opcode start.
#
# x86 only: ARM has no VEX encoding. Callers gate the x86 artifact and skip
# the arm one.
#
# The whole-file VEX total is printed for observation only (CPUID-guarded
# vector code is allowed there) and never fails the build.
set -euo pipefail

EXPECT_STRIPPED=0
if [ "${1:-}" = "--expect-stripped" ]; then
	EXPECT_STRIPPED=1
	shift
fi

SO="${1:?usage: gate_cgo_avx.sh [--expect-stripped] <x86 .so> [symbol]}"
EXPECT_SYMBOL="${2:-rt0}"
[ -f "$SO" ] || { echo "FATAL: gate_cgo_avx: no such file: $SO" >&2; exit 2; }

if [ "$EXPECT_STRIPPED" = "1" ]; then
	# The shipped artifact must still be the artifact: .dynsym survives
	# strip, so rt0 has to be there; anything else is the wrong file.
	if ! nm -D --defined-only "$SO" 2>/dev/null | grep -qw "$EXPECT_SYMBOL"; then
		echo "FATAL: gate_cgo_avx --expect-stripped: no $EXPECT_SYMBOL in .dynsym of $SO" >&2
		echo "  Not the core artifact (or not an ELF at all)." >&2
		exit 2
	fi
	# .symtab is what strip removes. readelf names the section directly;
	# nm prints nothing at all for a stripped file ("no symbols" goes to
	# stderr), so either signal on its own is enough and both are checked.
	if readelf -S "$SO" 2>/dev/null | grep -q '\.symtab'; then
		echo "FATAL: gate_cgo_avx --expect-stripped: .symtab still present in $SO" >&2
		echo "  The strip step did not run, or ran on a different file." >&2
		exit 1
	fi
	if nm "$SO" 2>/dev/null | grep -q .; then
		echo "FATAL: gate_cgo_avx --expect-stripped: symbols still present in $SO" >&2
		exit 1
	fi
	echo "gate_cgo_avx: $SO stripped: no .symtab, $EXPECT_SYMBOL still exported"
	exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if ! objdump -d "$SO" >"$work/dis.txt" 2>"$work/objdump.err"; then
	echo "FATAL: gate_cgo_avx: objdump cannot read $SO" >&2
	sed 's/^/  /' "$work/objdump.err" >&2
	exit 2
fi

read -r found hits < <(awk -v hitsfile="$work/hits.txt" '
	/^[0-9a-f]+ <.*>:/ {
		fn = $0
		keep = (fn ~ /cgo_sigaction|cgo_signal|cgo_trampoline/)
		if (keep) found++
		next
	}
	keep && ($2 == "c4" || $2 == "c5") && $0 ~ /\t[a-z]/ {
		print fn "  " $0 >> hitsfile
		n++
	}
	END { print found+0, n+0 }
' "$work/dis.txt")

# Whole-file VEX total, observation only.
total=$(awk '($2 == "c4" || $2 == "c5") && /\t[a-z]/ { n++ } END { print n+0 }' \
	"$work/dis.txt")

if [ "$found" -eq 0 ]; then
	echo "FATAL: gate_cgo_avx: no cgo signal function found in $SO" >&2
	echo "  The gate is blind here: the file may be stripped (run the gate" >&2
	echo "  before stripping), garble-built (garble links with -s, so the" >&2
	echo "  symbol table is gone -- gate a plain build of the same tree" >&2
	echo "  instead), not a Go module, or not x86." >&2
	exit 2
fi

if [ "$hits" -gt 0 ]; then
	echo "FATAL: gate_cgo_avx: $hits VEX-encoded instruction(s) in the cgo signal path of $SO" >&2
	echo "  A machine without AVX faults on the first one at load time (SIGILL)." >&2
	head -20 "$work/hits.txt" >&2
	exit 1
fi

echo "gate_cgo_avx: $SO clean: 0 VEX instructions in the cgo signal path ($found function(s) checked; whole-file VEX total $total, observation only)"
