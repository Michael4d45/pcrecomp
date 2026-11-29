"""Shared-body alias deduplication tests (generate.group_alias_clusters,
generate.lift_shared_body, generate.shared_body_wrapper).

Run: py -3 tools/lift/test_alias_dedup.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from generate import (
    group_alias_clusters,
    lift_shared_body,
    linear_disassemble_function,
    shared_body_wrapper,
)
from lift32 import Lifter


def _md():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return md


def test_group_alias_clusters():
    # Basic subset containment: start 0x1000 contains aliases 0x1004 and 0x1008;
    # start 0x2000 also contains 0x1008 (smaller body than 0x1000 -> wins tie);
    # EH host 0x3000 and non-EH host 0x3100 both contain 0x3050 -> non-EH wins;
    # overlapping orphan aliases 0x4000 > 0x4004 -> 0x4004 folds into 0x4000;
    # HLE 0x5000 neither folds nor hosts; EH entry 0x6000 does not fold.
    reached = {
        0x1000: {0x1000, 0x1002, 0x1004, 0x1006, 0x1008, 0x100A},
        0x1004: {0x1004, 0x1006, 0x1008, 0x100A},
        0x1008: {0x1008, 0x100A},
        0x2000: {0x2000, 0x1008, 0x100A},
        0x3000: {0x3000, 0x3010, 0x3050},
        0x3100: {0x3100, 0x3110, 0x3120, 0x3050},
        0x3050: {0x3050},
        0x4000: {0x4000, 0x4002, 0x4004},
        0x4004: {0x4004},
        0x5000: {0x5000, 0x5004},
        0x5004: {0x5004},
        0x6000: {0x1000, 0x1002},  # subset of 0x1000, but in no_fold
    }
    starts = {0x1000, 0x2000, 0x3000, 0x3100, 0x5000, 0x6000}
    clusters, folded_to = group_alias_clusters(
        reached, starts=starts, no_fold={0x5000, 0x6000}, no_host={0x5000}, eh_hosts={0x3000, 0x6000})

    assert folded_to[0x1004] == 0x1000, folded_to
    # 0x1008 is in both 0x1000 (6 insns) and 0x2000 (3 insns): smaller host wins.
    assert folded_to[0x1008] == 0x2000, folded_to
    # 0x3050 is in both EH 0x3000 (3 insns) and non-EH 0x3100 (4 insns): non-EH wins.
    assert folded_to[0x3050] == 0x3100, folded_to
    # Orphan alias cluster: 0x4004 folds into 0x4000.
    assert folded_to[0x4004] == 0x4000, folded_to
    # HLE 0x5000 must not host 0x5004.
    assert 0x5004 not in folded_to and 0x5004 in clusters, (folded_to, clusters)
    # no_fold 0x6000 stays a root.
    assert 0x6000 not in folded_to and 0x6000 in clusters, (folded_to, clusters)
    # Every folded target is a root (no chains) and every entry is accounted for once.
    all_out = set(clusters) | set(folded_to)
    assert all_out == set(reached), (all_out, set(reached))
    assert set(clusters).isdisjoint(set(folded_to))
    for alias, host in folded_to.items():
        assert host in clusters and alias in clusters[host]


def test_shared_body_basic_and_flag_reset():
    md = _md()
    # 0x401000: cmp eax, 1  (83 F8 01)
    # 0x401003: je 0x401008 (74 03)  -- alias entry! must NOT inherit static cmp from 0x401000
    # 0x401005: inc eax     (40)
    # 0x401006: jmp eax     (FF E0)  -- indirect tail call -> RECOMP_ITAIL_SHARED
    # 0x401008: ret         (C3)
    base = 0x00401000
    code = bytes([0x83, 0xF8, 0x01, 0x74, 0x03, 0x40, 0xFF, 0xE0, 0xC3])
    insns, leaders = linear_disassemble_function(md, code, base, base, base + len(code))
    lifter = Lifter(iat_map={}, precise_carry=True, precise_sbb=True)
    out, covered = lift_shared_body(lifter, 'body_00401000', insns, leaders, base, [base, base + 3, base + 8])

    assert covered == [0x00401000, 0x00401003, 0x00401008], covered
    assert 'static void RECOMP_SHARED_CC body_00401000(uint32_t entry_va) {' in out, out
    assert 'RECOMP_ENTER(entry_va);' in out, out
    assert 'switch (entry_va) {' in out, out
    for a in covered:
        assert f'case 0x{a:08X}u: goto L_{a:08X};' in out, out
        assert f'void sub_{a:08X}(void) {{ body_00401000(0x{a:08X}u); }}' in out, out
    # Alias entry at 0x401003 must reset static flag state and use runtime helper, not CMP_EQ(eax, 1).
    idx_label = out.index('L_00401003:')
    idx_next = out.index('L_00401005:')
    seg = out[idx_label:idx_next]
    assert 'recomp_cond_e(' in seg and 'CMP_EQ' not in seg, seg
    # Shared body uses RECOMP_ITAIL_SHARED, never plain RECOMP_ITAIL (musttail signature mismatch on Clang).
    assert 'RECOMP_ITAIL_SHARED(' in out, out
    assert not re.search(r'\bRECOMP_ITAIL\(', out), out


def test_shared_body_eh_frame_guarded():
    md = _md()
    # 0x402000: push ebp (55); mov ebp, esp (8B EC); xor eax, eax (33 C0)
    # 0x402005: inc eax (40)         -- EH resume point
    # 0x402006: pop ebp (5D); ret (C3) -- shared epilogue alias
    base = 0x00402000
    code = bytes([0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x40, 0x5D, 0xC3])
    insns, leaders = linear_disassemble_function(md, code, base, base, base + len(code))
    lifter = Lifter(iat_map={}, precise_carry=True, precise_sbb=True)
    out, covered = lift_shared_body(
        lifter, 'body_00402000', insns, leaders, base, [base, base + 6],
        eh_resume=[base + 5], eh_off=4)

    assert covered == [0x00402000, 0x00402006], covered
    assert 'const int _eh_active = (entry_va == 0x00402000u);' in out, out
    assert 'if (_eh_active) { RECOMP_EH_FRAME_INIT(4u, _eh_at); }' in out, out
    assert 'if (_eh_active) RECOMP_EH_LEAVE();' in out, out
    assert 'RECOMP_ITAIL_SHARED_EH(' in out, out
    assert not re.search(r'\bRECOMP_ITAIL(?:_EH)?\(', out), out
    assert shared_body_wrapper(0x00402006, 'body_00402000') == 'void sub_00402006(void) { body_00402000(0x00402006u); }\n'


def test_shared_body_push_return_label_not_fused_across_alias():
    md = _md()
    # 0x403000: push 0x40300A (68 0A 30 40 00)
    # 0x403005: jmp 0x405000  (E9 F6 1F 00 00)  -- alias entry! must NOT be skipped
    # 0x40300A: ret           (C3)
    base = 0x00403000
    code = bytes([0x68, 0x0A, 0x30, 0x40, 0x00, 0xE9, 0xF6, 0x1F, 0x00, 0x00, 0xC3])
    insns, leaders = linear_disassemble_function(
        md, code, base, base, base + len(code), reached={base, base + 5, base + 10})
    lifter = Lifter(iat_map={}, lifted={0x00405000})
    out, _ = lift_shared_body(lifter, 'body_00403000', insns, leaders, base, [base, base + 5])
    seg = out[out.index('L_00403005:'):out.index('L_0040300A:')]
    assert 'goto L_00405000;' in seg, seg
    assert 'L_00405000: RECOMP_ITAIL_SHARED(0x00405000u);' in out, out


def main():
    test_group_alias_clusters()
    test_shared_body_basic_and_flag_reset()
    test_shared_body_eh_frame_guarded()
    test_shared_body_push_return_label_not_fused_across_alias()
    print('test_alias_dedup: ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
