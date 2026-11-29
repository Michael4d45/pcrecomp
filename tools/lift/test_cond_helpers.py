"""Per-condition fast-path helpers emitted by lift32.

When the flag setter is unknown at lift time (join points, entry-reads-flags,
functions with indirect jumps), lift32 emits specialized per-condition helpers
(recomp_cond_e, recomp_cond_l, ...) instead of the monolithic recomp_cond_cf
dispatcher so MSVC /O2 and GCC/Clang can inline the 3-5 line fast path without
computing parity or unused flags, and without keeping _cf live on non-carry
branches.

Run: py -3 tools/lift/test_cond_helpers.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter


def lift_seq(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    lifter = Lifter()
    out = []
    for insn in md.disasm(code, 0x1000):
        out += lifter.lift_instruction(LinearInstruction(insn))
    return "\n".join(out)


def main():
    bad = 0

    # Unknown flag state (bare jcc at function start).
    unknown_cases = [
        (b"\x74\x00", "recomp_cond_e(_flag_k, _flag_a, _flag_b)"),
        (b"\x75\x00", "recomp_cond_ne(_flag_k, _flag_a, _flag_b)"),
        (b"\x7c\x00", "recomp_cond_l(_flag_k, _flag_a, _flag_b)"),
        (b"\x7d\x00", "recomp_cond_ge(_flag_k, _flag_a, _flag_b)"),
        (b"\x7e\x00", "recomp_cond_le(_flag_k, _flag_a, _flag_b)"),
        (b"\x7f\x00", "recomp_cond_g(_flag_k, _flag_a, _flag_b)"),
        (b"\x78\x00", "recomp_cond_s(_flag_k, _flag_a, _flag_b)"),
        (b"\x79\x00", "recomp_cond_ns(_flag_k, _flag_a, _flag_b)"),
        (b"\x72\x00", "recomp_cond_b_cf(_flag_k, _flag_a, _flag_b, _cf)"),
        (b"\x73\x00", "recomp_cond_ae_cf(_flag_k, _flag_a, _flag_b, _cf)"),
        (b"\x76\x00", "recomp_cond_be_cf(_flag_k, _flag_a, _flag_b, _cf)"),
        (b"\x77\x00", "recomp_cond_a_cf(_flag_k, _flag_a, _flag_b, _cf)"),
        (b"\x70\x00", "recomp_cond_slow(_flag_k, _flag_a, _flag_b, CC_O)"),
        (b"\x71\x00", "recomp_cond_slow(_flag_k, _flag_a, _flag_b, CC_NO)"),
        (b"\x7a\x00", "recomp_cond_slow(_flag_k, _flag_a, _flag_b, CC_P)"),
        (b"\x7b\x00", "recomp_cond_slow(_flag_k, _flag_a, _flag_b, CC_NP)"),
    ]
    for code, expected in unknown_cases:
        c = lift_seq(code)
        if expected not in c:
            print("FAIL unknown %s: expected %r in:\n  %s" % (code.hex(), expected, c))
            bad += 1

    # Known add/inc setter: direct expressions for zero/sign/carry, no monolithic recomp_cond.
    # add eax, ebx; je +0
    c = lift_seq(b"\x01\xd8\x74\x00")
    if "((uint32_t)(_flag_a + _flag_b) == 0)" not in c or "recomp_cond" in c:
        print("FAIL add+je:\n  %s" % c)
        bad += 1

    # inc eax; jbe +0 (preserves _cf, direct ZF check)
    c = lift_seq(b"\x40\x76\x00")
    if "(_cf != 0 || ((uint32_t)(_flag_a + _flag_b) == 0))" not in c or "recomp_cond" in c:
        print("FAIL inc+jbe:\n  %s" % c)
        bad += 1

    # sahf (eflags setter); ja +0 -> direct bit test on _flag_a
    c = lift_seq(b"\x9e\x77\x00")
    if "((_flag_a & 0x41u) == 0)" not in c or "recomp_cond" in c:
        print("FAIL sahf+ja:\n  %s" % c)
        bad += 1

    print("test_cond_helpers: %s" % ("FAILED" if bad else "ok"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
