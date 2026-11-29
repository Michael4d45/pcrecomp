"""Cross-block live-flags (dead flag elimination) and reaching flag-state
propagation tests for lift32.analyze_flags_cfg and generate.lift_function_linear.

Run: py -3 tools/lift/test_cross_block_flags.py
"""
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from generate import (
    lift_function_linear,
    lift_shared_body,
    linear_disassemble_function,
)
from lift32 import Lifter


def _md():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return md


def _lift(code, base=0x00401000, iat_map=None, eh_resume=None, shared_entries=None):
    md = _md()
    insns, leaders = linear_disassemble_function(md, code, base, base, base + len(code))
    lifter = Lifter(iat_map=iat_map or {}, precise_carry=True, precise_sbb=True)
    if shared_entries is not None:
        out, _ = lift_shared_body(lifter, 'body_test', insns, leaders, base, shared_entries,
                                  eh_resume=eh_resume)
        return out
    return lift_function_linear(lifter, 'sub_test', insns, leaders, base, eh_resume=eh_resume)


def _insn_slice(c, va):
    """Return the C lines emitted for the instruction at `va`."""
    tag = f'/* 0x{va:08X}:'
    lines = c.splitlines()
    for i, l in enumerate(lines):
        if tag in l:
            # Include any preceding _flag_a / _cf lines belonging to this instruction
            # (up to the previous instruction comment or label).
            lo = i
            while lo > 0:
                prev = lines[lo - 1].strip()
                if not prev or prev.endswith(':') or '/* 0x' in prev or prev.startswith(('if (', 'goto ', 'RECOMP_')):
                    break
                lo -= 1
            is_comment_first = lines[i].lstrip().startswith('/*')
            hi = i + 1
            while hi < len(lines):
                nxt = lines[hi].strip()
                if not nxt or nxt.endswith(':') or '/* 0x' in nxt or nxt.startswith(('L_', '}', 'if (')):
                    break
                if nxt.startswith('_flag_a =') and not is_comment_first:
                    break
                if any(tok in nxt for tok in ('_flag_a =', '_flag_k =', '_flag_b =', '_cf =', 'recomp_flags_')):
                    hi += 1
                    continue
                break
            return '\n'.join(lines[lo:hi])
    raise AssertionError(f'VA 0x{va:08X} not found in:\n{c}')


def test_cross_block_dead_flags_elided():
    # B1 (0x401000): sub esp, 0x10 (83 EC 10); xor edx, edx (31 D2); jmp B2 (EB 00)
    # B2 (0x401007): cmp eax, ebx (39 D8); jl B3 (7C 02); mov eax, 1 (B8 01 00 00 00); ret (C3)
    # B3 (0x401011): xor eax, eax (31 C0); ret (C3)  -- xor before ret is LIVE (RECOMP_FLAGS_OUT)!
    base = 0x00401000
    code = bytes([
        0x83, 0xEC, 0x10,             # +0: sub esp, 0x10  (dead: killed by xor)
        0x31, 0xD2,                   # +3: xor edx, edx   (dead across jmp: killed by cmp in B2)
        0xEB, 0x00,                   # +5: jmp +0 (B2 = +7)
        0x39, 0xD8,                   # +7: cmp eax, ebx
        0x7C, 0x06,                   # +9: jl B3 (+17)
        0xB8, 0x01, 0x00, 0x00, 0x00, # +11: mov eax, 1
        0xC3,                         # +16: ret
        0x31, 0xC0,                   # +17: xor eax, eax  (live into ret's RECOMP_FLAGS_OUT)
        0xC3,                         # +19: ret
    ])
    c = _lift(code, base)
    s_sub = _insn_slice(c, base + 0)
    s_xor_dead = _insn_slice(c, base + 3)
    s_xor_ret = _insn_slice(c, base + 17)
    assert '_flag_' not in s_sub and '_cf' not in s_sub, s_sub
    assert '_flag_' not in s_xor_dead and '_cf' not in s_xor_dead, s_xor_dead
    assert '_flag_k = FK_TEST;' in s_xor_ret and '_cf = 0;' in s_xor_ret, s_xor_ret


def test_live_on_one_branch_not_elided():
    # add eax, ebx (01 D8); jecxz B_read (E3 04)
    # B_kill: cmp ecx, 0 (83 F9 00); ret (C3)
    # B_read: je done (74 01); nop (90); done: ret (C3)
    base = 0x00401000
    code = bytes([
        0x01, 0xD8,       # +0: add eax, ebx  (live via jecxz -> B_read!)
        0xE3, 0x04,       # +2: jecxz +4 (+8)
        0x83, 0xF9, 0x00, # +4: cmp ecx, 0
        0xC3,             # +7: ret
        0x74, 0x01,       # +8: je +1 (+11)
        0x90,             # +10: nop
        0xC3,             # +11: ret
    ])
    c = _lift(code, base)
    s_add = _insn_slice(c, base + 0)
    assert '_flag_k = FK_ADD;' in s_add and '_flag_a =' in s_add, s_add
    # Forward propagation: B_read (+8) has single predecessor (+0 add), so je uses direct add check!
    s_je = _insn_slice(c, base + 8)
    assert '((uint32_t)(_flag_a + _flag_b) == 0)' in s_je and 'recomp_cond' not in s_je, s_je


def test_inc_dec_preserves_cf_cross_block():
    # cmp edi, 0x20 (83 FF 20); jmp B2 (EB 00)
    # B2: inc ecx (41); inc edx (42); jae done (73 01); nop (90); done: ret (C3)
    # - cmp MUST keep flags (CF is live across both inc instructions to jae!).
    # - inc ecx tuple is dead (killed by inc edx), so inc ecx elides tuple writes!
    # - inc edx tuple is live (read by jae), so inc edx keeps tuple writes!
    # - jae sees static ('inc', 32) and reads (_cf == 0)!
    base = 0x00401000
    code = bytes([
        0x83, 0xFF, 0x20, # +0: cmp edi, 0x20
        0xEB, 0x00,       # +3: jmp +0 (+5)
        0x41,             # +5: inc ecx (dead tuple, CF passes through)
        0x42,             # +6: inc edx (live tuple)
        0x73, 0x01,       # +7: jae +1 (+10)
        0x90,             # +9: nop
        0xC3,             # +10: ret
    ])
    c = _lift(code, base)
    s_cmp = _insn_slice(c, base + 0)
    s_inc1 = _insn_slice(c, base + 5)
    s_inc2 = _insn_slice(c, base + 6)
    s_jae = _insn_slice(c, base + 7)
    assert '_cf = (uint32_t)CMP_B(_flag_a, _flag_b);' in s_cmp, s_cmp
    assert '_flag_' not in s_inc1, s_inc1
    assert '_flag_k = FK_INC;' in s_inc2, s_inc2
    assert '(_cf == 0)' in s_jae, s_jae


def test_shift_and_rotate_quirks():
    # 1) Variable shift count (`shl ecx, cl`) does NOT kill prior `sub` flags!
    base = 0x00401000
    code_var = bytes([
        0x29, 0xD8,       # +0: sub eax, ebx  (MUST keep flags: cl might be 0!)
        0xD3, 0xE1,       # +2: shl ecx, cl
        0x74, 0x01,       # +4: je +1 (+7)
        0x90,             # +6: nop
        0xC3,             # +7: ret
    ])
    c_var = _lift(code_var, base)
    s_sub = _insn_slice(c_var, base + 0)
    assert '_flag_k = FK_CMP;' in s_sub, s_sub

    # 2) Constant nonzero shift (`shl ecx, 2`) DOES kill prior `sub`, AND when
    #    its own output is killed by `cmp`, its `recomp_flags_pack` is elided!
    code_const = bytes([
        0x29, 0xD8,       # +0: sub eax, ebx  (dead: killed by shl ecx, 2)
        0xC1, 0xE1, 0x02, # +2: shl ecx, 2    (dead: killed by cmp)
        0x39, 0xD8,       # +5: cmp eax, ebx
        0x74, 0x01,       # +7: je +1 (+10)
        0x90,             # +9: nop
        0xC3,             # +10: ret
    ])
    c_const = _lift(code_const, base)
    s_sub2 = _insn_slice(c_const, base + 0)
    s_shl2 = _insn_slice(c_const, base + 2)
    assert '_flag_' not in s_sub2 and '_cf' not in s_sub2, s_sub2
    assert 'recomp_flags_pack' not in s_shl2 and '_cf' not in s_shl2, s_shl2

    # 3) Rotate through carry (`rcr ecx, 1`) reads prior `sub`'s CF!
    code_rcr = bytes([
        0x29, 0xD8,       # +0: sub eax, ebx  (live: rcr reads _cf!)
        0xD1, 0xD9,       # +2: rcr ecx, 1
        0x73, 0x01,       # +4: jae +1 (+7)
        0x90,             # +6: nop
        0xC3,             # +7: ret
    ])
    c_rcr = _lift(code_rcr, base)
    s_sub3 = _insn_slice(c_rcr, base + 0)
    assert '_cf = (uint32_t)CMP_B(_flag_a, _flag_b);' in s_sub3, s_sub3


def test_adc_sbb_and_call_flags_out():
    # add eax, ebx (01 D8); adc edx, ecx (11 CA); cmp edx, 0 (83 FA 00); je done (74 05); call +0 (E8 00 00 00 00); done: ret (C3)
    base = 0x00401000
    code = bytes([
        0x01, 0xD8,                   # +0: add eax, ebx (live: read by adc)
        0x11, 0xCA,                   # +2: adc edx, ecx (reads carry; its own flags dead before cmp!)
        0x83, 0xFA, 0x00,             # +4: cmp edx, 0
        0x74, 0x05,                   # +7: je done (+14)
        0xE8, 0x00, 0x00, 0x00, 0x00, # +9: call +0
        0xC3,                         # +14: ret
    ])
    c = _lift(code, base)
    s_add = _insn_slice(c, base + 0)
    s_adc = _insn_slice(c, base + 2)
    assert '_flag_k = FK_ADD;' in s_add, s_add
    assert 'recomp_carry(' in s_adc and 'recomp_flags_adc' not in s_adc, s_adc

    # Arithmetic right before `call` MUST keep flags for RECOMP_FLAGS_OUT()!
    code_call = bytes([
        0x01, 0xD8,                   # +0: add eax, ebx (live into call's RECOMP_FLAGS_OUT)
        0xE8, 0x00, 0x00, 0x00, 0x00, # +2: call +0
        0xC3,                         # +7: ret
    ])
    c_call = _lift(code_call, base)
    assert '_flag_k = FK_ADD;' in _insn_slice(c_call, base + 0), c_call


def test_forward_diamond_agree_vs_disagree_and_width():
    # Diamond where BOTH sides end in 32-bit cmp/sub -> join block uses CMP_L directly!
    base = 0x00401000
    code_agree = bytes([
        0xE3, 0x04,       # +0: jecxz side2 (+6)
        0x39, 0xD8,       # +2: cmp eax, ebx  -> ('cmp', 32)
        0xEB, 0x02,       # +4: jmp join (+8)
        0x29, 0xD8,       # +6: sub eax, ebx  -> ('cmp', 32)
        0x7C, 0x01,       # +8: jl done (+11)
        0x90,             # +10: nop
        0xC3,             # +11: ret
    ])
    c_agree = _lift(code_agree, base)
    s_jl = _insn_slice(c_agree, base + 8)
    assert 'CMP_L(_flag_a, _flag_b)' in s_jl and 'recomp_cond' not in s_jl, s_jl

    # Diamond where one side is `cmp` and the other is `test` -> join MUST use recomp_cond_l!
    code_disagree = bytes([
        0xE3, 0x04,       # +0: jecxz side2 (+6)
        0x39, 0xD8,       # +2: cmp eax, ebx  -> ('cmp', 32)
        0xEB, 0x02,       # +4: jmp join (+8)
        0x85, 0xC0,       # +6: test eax, eax -> ('test', 32)
        0x7C, 0x01,       # +8: jl done (+11)
        0x90,             # +10: nop
        0xC3,             # +11: ret
    ])
    c_disagree = _lift(code_disagree, base)
    s_jl2 = _insn_slice(c_disagree, base + 8)
    assert 'recomp_cond_l(' in s_jl2, s_jl2

    # Diamond where one side is 8-bit `test al, 5` and other is 32-bit `test eax, 5`
    # before `jp`: width differs so MUST NOT fold to a single width RECOMP_PF!
    code_width = bytes([
        0xE3, 0x04,                   # +0: jecxz side2 (+6)
        0xA8, 0x05,                   # +2: test al, 5     -> ('test', 8)
        0xEB, 0x05,                   # +4: jmp join (+11)
        0xA9, 0x05, 0x00, 0x00, 0x00, # +6: test eax, 5    -> ('test', 32)
        0x7A, 0x01,                   # +11: jp done (+14)
        0x90,                         # +13: nop
        0xC3,                         # +14: ret
    ])
    c_width = _lift(code_width, base)
    s_jp = _insn_slice(c_width, base + 11)
    assert 'recomp_cond_slow(' in s_jp and 'RECOMP_PF' not in s_jp, s_jp


def test_sahf_and_x87_cross_block():
    # fnstsw ax (DF E0); sahf (9E); jmp B2 (EB 00); B2: jp done (7A 01); nop (90); done: ret (C3)
    base = 0x00401000
    code = bytes([
        0xDF, 0xE0, # +0: fnstsw ax
        0x9E,       # +2: sahf -> ('eflags', 32)
        0xEB, 0x00, # +3: jmp B2 (+5)
        0x7A, 0x01, # +5: jp done (+8)
        0x90,       # +7: nop
        0xC3,       # +8: ret
    ])
    c = _lift(code, base)
    s_jp = _insn_slice(c, base + 5)
    assert '((_flag_a >> 2) & 1u)' in s_jp and 'recomp_cond' not in s_jp, s_jp


def test_resolved_jump_table_avoids_label_all():
    # Function with static jump table `jmp dword ptr [eax*4 + table]`:
    #   +0:  xor edx, edx           (31 D2)          -- dead before cmp!
    #   +2:  cmp eax, 1             (83 F8 01)
    #   +5:  ja arm1                (77 0B)          -- should use direct CMP_A, not recomp_cond_a_cf!
    #   +7:  jmp [eax*4 + 0x401014] (FF 24 85 14 10 40 00)
    #   +14: mov eax, 10; ret       (B8 0A 00 00 00 C3)  -- arm0 (+14 = 0x40100E)
    #   +20: [jump table at +20 = 0x401014: arm0, arm1]
    #   +28: mov eax, 20; ret       (B8 14 00 00 00 C3)  -- arm1 (+28 = 0x40101C)
    base = 0x00401000
    table_va = base + 20
    arm0 = base + 14
    arm1 = base + 28
    code = (
        bytes([0x31, 0xD2, 0x83, 0xF8, 0x01, 0x77, 21])  # +0..+6 (ja to +28: 28-7=21)
        + bytes([0xFF, 0x24, 0x85]) + struct.pack('<I', table_va)  # +7..+13
        + bytes([0xB8, 0x0A, 0x00, 0x00, 0x00, 0xC3])              # +14..+19
        + struct.pack('<II', arm0, arm1)                            # +20..+27 (data table)
        + bytes([0xB8, 0x14, 0x00, 0x00, 0x00, 0xC3])              # +28..+33
    )
    reached = {base + 0, base + 2, base + 5, base + 7, base + 14, base + 19, base + 28, base + 33}
    md = _md()
    insns, leaders = linear_disassemble_function(md, code, base, base, base + len(code), reached=reached)
    lifter = Lifter(iat_map={}, precise_carry=True, precise_sbb=True)
    c = lift_function_linear(lifter, 'sub_switch', insns, leaders, base)

    # Not label_all: intermediate cmp/ja addresses should NOT have labels!
    assert f'L_{base + 2:08X}:' not in c, c
    assert f'L_{base + 5:08X}:' not in c, c
    # Switch arms DO appear in _ljump!
    assert f'case 0x{arm0:08X}u: goto L_{arm0:08X};' in c, c
    assert f'case 0x{arm1:08X}u: goto L_{arm1:08X};' in c, c
    # Dead xor before cmp elided, and ja uses direct CMP_A!
    assert '_flag_' not in _insn_slice(c, base + 0), c
    assert 'CMP_A(_flag_a, _flag_b)' in _insn_slice(c, base + 5), c
    assert 'recomp_cond' not in c, c

    # Jump table pointing to external handlers BELOW func_start (like THIS_COD):
    # should still be recognized as a resolved table (not label_all)!
    code_start = 0x00401000
    ext_handler = 0x00401000
    fn_start = 0x00401020
    ext_tbl = 0x00401010
    buf = bytearray(0x40)
    buf[0] = 0xC3  # external handler at 0x401000: ret
    struct.pack_into('<II', buf, ext_tbl - code_start, ext_handler, ext_handler)
    fn_bytes = (
        bytes([0x31, 0xD2, 0x83, 0xF8, 0x01, 0x74, 0x07])       # +0: xor edx,edx; +2: cmp eax,1; +5: je +7 (+14)
        + bytes([0xFF, 0x24, 0x85]) + struct.pack('<I', ext_tbl) # +7: jmp [eax*4 + 0x401010]
        + bytes([0xC3])                                          # +14: ret
    )
    buf[fn_start - code_start:fn_start - code_start + len(fn_bytes)] = fn_bytes
    reached_ext = {fn_start + 0, fn_start + 2, fn_start + 5, fn_start + 7, fn_start + 14}
    insns2, leaders2 = linear_disassemble_function(
        md, bytes(buf), code_start, fn_start, fn_start + len(fn_bytes), reached=reached_ext)
    c2 = lift_function_linear(Lifter(iat_map={}, precise_carry=True, precise_sbb=True),
                              'sub_ext_tbl', insns2, leaders2, fn_start)
    assert f'L_{fn_start + 5:08X}:' not in c2, c2
    assert 'CMP_EQ(_flag_a, _flag_b)' in _insn_slice(c2, fn_start + 5), c2
    assert '_flag_' not in _insn_slice(c2, fn_start + 0), c2
    assert 'recomp_cond' not in c2, c2


def test_eh_resume_and_shared_entry_reset_flags():
    # EH resume at +5 (`je done`) must NOT inherit static `cmp` from +0!
    base = 0x00401000
    code = bytes([
        0x83, 0xF8, 0x01, # +0: cmp eax, 1
        0xEB, 0x02,       # +3: jmp +2 (+7)
        0x74, 0x00,       # +5: je +0 (+7) -- EH resume point!
        0xC3,             # +7: ret
    ])
    c = _lift(code, base, eh_resume=[base + 5])
    s_je = _insn_slice(c, base + 5)
    assert 'recomp_cond_e(' in s_je and 'CMP_EQ' not in s_je, s_je

    # Shared body alias entry at +3 (`je done`) must NOT inherit `cmp` from +0!
    code2 = bytes([
        0x83, 0xF8, 0x01, # +0: cmp eax, 1
        0x74, 0x01,       # +3: je +1 (+6) -- shared alias entry!
        0x90,             # +5: nop
        0xC3,             # +6: ret
    ])
    c2 = _lift(code2, base, shared_entries=[base, base + 3])
    s_je2 = _insn_slice(c2, base + 3)
    assert 'recomp_cond_e(' in s_je2 and 'CMP_EQ' not in s_je2, s_je2


def test_loop_header_and_sbb_cross_block():
    # Preheader: cmp eax, 0 (83 F8 00) -> ('cmp', 32)
    # Loop header (+3): je done (74 05); dec eax (48); cmp eax, 0 (83 F8 00); jmp loop (EB F6)
    # Done (+10): ret (C3)
    # Both preheader and backedge end in ('cmp', 32) -> loop header je uses CMP_EQ!
    # Also `dec eax` is dead before `cmp eax, 0`!
    base = 0x00401000
    code = bytes([
        0x83, 0xF8, 0x00, # +0: cmp eax, 0
        0x74, 0x06,       # +3: je done (+11)
        0x48,             # +5: dec eax  (dead before cmp!)
        0x83, 0xF8, 0x00, # +6: cmp eax, 0
        0xEB, 0xF8,       # +9: jmp loop (+3)
        0xC3,             # +11: ret
    ])
    c = _lift(code, base)
    assert 'CMP_EQ(_flag_a, _flag_b)' in _insn_slice(c, base + 3), c
    assert 'recomp_cond' not in c, c
    assert '_flag_' not in _insn_slice(c, base + 5), c

    # Cross-block cmp -> jmp -> sbb eax, eax -> cmp eax, 0:
    # - cmp keeps flags, forward prop gives ('cmp', 32) to sbb block -> CMP_B(_flag_a, _flag_b)!
    # - sbb elides recomp_flags_sbb because cmp kills it!
    code_sbb = bytes([
        0x83, 0xF8, 0x01, # +0: cmp eax, 1
        0xEB, 0x00,       # +3: jmp +0 (+5)
        0x19, 0xC0,       # +5: sbb eax, eax
        0x83, 0xF8, 0x00, # +7: cmp eax, 0
        0x74, 0x01,       # +10: je +1 (+13)
        0x90,             # +12: nop
        0xC3,             # +13: ret
    ])
    c_sbb = _lift(code_sbb, base)
    s_sbb = _insn_slice(c_sbb, base + 5)
    assert 'CMP_B(_flag_a, _flag_b)' in s_sbb and 'recomp_flags_sbb' not in s_sbb, s_sbb


def test_pushfd_lahf_keep_flags_live_and_iat_jmp():
    # add eax, ebx; jmp B2; B2: pushfd; pop eax; ret -> add MUST keep flags for pushfd!
    base = 0x00401000
    code = bytes([
        0x01, 0xD8, # +0: add eax, ebx
        0xEB, 0x00, # +2: jmp +0 (+4)
        0x9C,       # +4: pushfd
        0x58,       # +5: pop eax
        0xC3,       # +6: ret
    ])
    c = _lift(code, base)
    assert '_flag_k = FK_ADD;' in _insn_slice(c, base + 0), c

    # IAT indirect tail jump `jmp dword ptr [0x00651000]` does NOT force label_all or _ljump!
    code_iat = bytes([
        0x31, 0xD2,                               # +0: xor edx, edx (dead before cmp)
        0x39, 0xD8,                               # +2: cmp eax, ebx
        0x74, 0x06,                               # +4: je done (+12)
        0xFF, 0x25, 0x00, 0x10, 0x65, 0x00,       # +6: jmp dword ptr [0x00651000]
        0xC3,                                     # +12: ret
    ])
    c_iat = _lift(code_iat, base, iat_map={0x00651000: ('KERNEL32.dll', 'ExitProcess')})
    assert '_ljump:' not in c_iat, c_iat
    assert '_flag_' not in _insn_slice(c_iat, base + 0), c_iat
    assert 'CMP_EQ(_flag_a, _flag_b)' in _insn_slice(c_iat, base + 4), c_iat


def main():
    test_cross_block_dead_flags_elided()
    test_live_on_one_branch_not_elided()
    test_inc_dec_preserves_cf_cross_block()
    test_shift_and_rotate_quirks()
    test_adc_sbb_and_call_flags_out()
    test_forward_diamond_agree_vs_disagree_and_width()
    test_sahf_and_x87_cross_block()
    test_resolved_jump_table_avoids_label_all()
    test_eh_resume_and_shared_entry_reset_flags()
    test_loop_header_and_sbb_cross_block()
    test_pushfd_lahf_keep_flags_live_and_iat_jmp()
    print('test_cross_block_flags: ok')
    return 0


if __name__ == '__main__':
    sys.exit(main())
