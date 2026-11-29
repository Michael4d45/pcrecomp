/* flags_selftest -- flags cross calls and tail jumps between lifted functions.
 *
 * The shape is the MSVC CRT's `cos`: a load helper sets ZF and returns, the
 * caller falls through (a tail transfer, since the next address is its own
 * catalogued entry, `_CIcos`), and that function's first `je` tests the
 * helper's ZF. Written the way lift32 emits it: FUNCTION_LOCALS, RECOMP_ENTER,
 * RECOMP_CALL + RECOMP_FLAGS_IN, `ret` as RECOMP_FLAGS_OUT.
 *
 *   cl /I. flags_selftest.c && flags_selftest
 */
#include <stdio.h>
#include <stdint.h>
#ifndef RECOMP_TLS
#define RECOMP_TLS
#endif
#define RECOMP_FLAT_MEMORY
#define RECOMP_GENERATED_CODE     /* the register names, as in lifted C */
#include "recomp_types.h"

uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp, g_cur_func;
ptrdiff_t g_mem_base;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx, g_icall_count;
#ifdef RECOMP_TRACE
void recomp_trace_enter(uint32_t va) { (void)va; }
#endif

static int took_je;

#define LOCALS int _fpu_cmp = 0; uint32_t _cf = 0; int _df = 1; \
               uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; \
               uint32_t _itail_tgt = 0; (void)_fpu_cmp; (void)_df; (void)_itail_tgt;

/* 0x1000: cmp eax, 7; ret  -- ZF = (eax == 7) */
static void helper(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x1000u);
    _flag_a = eax; _flag_b = 7; _cf = CMP_B(_flag_a, _flag_b); _flag_k = FK_CMP;
    RECOMP_FLAGS_OUT(); esp += 4; RECOMP_REGS_OUT(); return;
}

/* 0x2000: _CIcos -- je on flags it did not set */
static void ci_entry(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x2000u);
    took_je = recomp_cond_cf(_flag_k, _flag_a, _flag_b, CC_E, _cf);
    RECOMP_FLAGS_OUT(); esp += 4; RECOMP_REGS_OUT(); return;
}

/* 0x3000: cos -- call helper, then fall through into 0x2000 */
static void outer(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x3000u);
    RECOMP_CALL(helper);
    RECOMP_FLAGS_IN();
    RECOMP_ITAIL(0x2000u); RECOMP_REGS_OUT(); return;
}

/* 0x4000: cmp eax, 1 with eax = 0 (ZF = 0), then call 0x2000 directly */
static void caller_nz(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x4000u);
    _flag_a = eax; _flag_b = 1; _cf = CMP_B(_flag_a, _flag_b); _flag_k = FK_CMP;
    RECOMP_CALL(ci_entry);
    RECOMP_FLAGS_IN();
    RECOMP_FLAGS_OUT(); esp += 4; RECOMP_REGS_OUT(); return;
}

recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup(uint32_t va) { return va == 0x2000u ? ci_entry : NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

/* Reference implementation of the original monolithic recomp_cond / recomp_cond_cf
 * so the fast-path split is checked exhaustively across every kind, shift, cc, cf. */
static int ref_cond(uint32_t kind, uint32_t a, uint32_t b, int cc) {
    uint32_t r, sh = FK_SHIFT(kind);
    int zf, sf, cf, of, pf;
    kind = FK_KIND(kind);
    if (kind == FK_EFLAGS) {
        cf = (int)(a & 1u); pf = (int)((a >> 2) & 1u);
        zf = (int)((a >> 6) & 1u); sf = (int)((a >> 7) & 1u);
        of = (int)((a >> 11) & 1u);
        goto decide;
    }
    if (kind == FK_FCOM) {
        int32_t v = (int32_t)a;
        if (v == 2) {
            switch (cc) {
            case CC_E: case CC_B: case CC_BE: case CC_P: return 1;
            default:                                     return 0;
            }
        }
        switch (cc) {
        case CC_NP:               return 1;
        case CC_E:                return v == 0;
        case CC_NE:               return v != 0;
        case CC_B:  case CC_L:    return v <  0;
        case CC_BE: case CC_LE:   return v <= 0;
        case CC_A:  case CC_G:    return v >  0;
        case CC_AE: case CC_GE:   return v >= 0;
        default:                  return 0;
        }
    }
    switch (kind) {
    case FK_ADD: case FK_INC:
        r = a + b; cf = (r < a); of = (int)((~(a ^ b) & (a ^ r)) >> 31); break;
    case FK_TEST:
        r = a & b; cf = 0; of = 0; break;
    case FK_BT:
        r = 0; cf = (int)((a >> (b & 31)) & 1u); of = 0; break;
    default:
        r = a - b; cf = (a < b); of = (int)(((a ^ b) & (a ^ r)) >> 31); break;
    }
    zf = (r == 0); sf = (int)(r >> 31);
    pf = (int)recomp_parity8((uint8_t)(r >> sh));
decide:
    switch (cc) {
    case CC_E:   return zf;
    case CC_NE:  return !zf;
    case CC_S:   return sf;
    case CC_NS:  return !sf;
    case CC_G:   return !zf && (sf == of);
    case CC_GE:  return sf == of;
    case CC_L:   return sf != of;
    case CC_LE:  return zf || (sf != of);
    case CC_A:   return !cf && !zf;
    case CC_AE:  return !cf;
    case CC_B:   return cf;
    case CC_BE:  return cf || zf;
    case CC_O:   return of;
    case CC_NO:  return !of;
    case CC_P:   return pf;
    case CC_NP:  return !pf;
    }
    return 0;
}

static int ref_cond_cf(uint32_t kind, uint32_t a, uint32_t b, int cc, uint32_t cf) {
    if ((FK_KIND(kind) == FK_INC || FK_KIND(kind) == FK_DEC) &&
        (cc == CC_B || cc == CC_AE || cc == CC_A || cc == CC_BE)) {
        int zf = ref_cond(kind, a, b, CC_E);
        switch (cc) {
        case CC_B:  return cf != 0;
        case CC_AE: return cf == 0;
        case CC_A:  return cf == 0 && !zf;
        default:    return cf != 0 || zf;
        }
    }
    return ref_cond(kind, a, b, cc);
}

static int test_fast_paths(void) {
    static const uint32_t kinds[] = {
        FK_NONE, FK_CMP, FK_DEC, FK_TEST, FK_ADD, FK_INC, FK_BT, FK_FCOM, FK_EFLAGS, 99u
    };
    static const uint32_t shifts[] = { 0u, 16u, 24u };
    static const uint32_t vals[] = {
        0u, 1u, 2u, 3u, 0xFFu, 0x100u, 0x7Fu, 0x80u, 0x7FFFu, 0x8000u,
        0x7FFFFFFFu, 0x80000000u, 0x80000001u, 0xFFFFFFFEu, 0xFFFFFFFFu,
        0x00000202u, 0x000008C5u, 0x01020304u, 0xFF000000u, 0x00FF0000u
    };
    int fails = 0;
    size_t nk = sizeof(kinds) / sizeof(kinds[0]);
    size_t ns = sizeof(shifts) / sizeof(shifts[0]);
    size_t nv = sizeof(vals) / sizeof(vals[0]);

    for (size_t ik = 0; ik < nk; ik++) {
        for (size_t is = 0; is < ns; is++) {
            uint32_t k = FK_NARROW(kinds[ik], shifts[is]);
            for (size_t ia = 0; ia < nv; ia++) {
                uint32_t a = vals[ia];
                for (size_t ib = 0; ib < nv; ib++) {
                    uint32_t b = vals[ib];
                    for (int cc = CC_E; cc <= CC_NP; cc++) {
                        int exp = ref_cond(k, a, b, cc);
                        int got = recomp_cond(k, a, b, cc);
                        int slow = recomp_cond_slow(k, a, b, cc);
                        if (got != exp || slow != exp) {
                            if (fails < 10)
                                printf("FAIL cond k=0x%X a=0x%X b=0x%X cc=%d: exp=%d got=%d slow=%d\n",
                                       k, a, b, cc, exp, got, slow);
                            fails++;
                        }
                        for (uint32_t cf = 0; cf <= 1; cf++) {
                            int exp_cf = ref_cond_cf(k, a, b, cc, cf);
                            int got_cf = recomp_cond_cf(k, a, b, cc, cf);
                            if (got_cf != exp_cf) {
                                if (fails < 10)
                                    printf("FAIL cond_cf k=0x%X a=0x%X b=0x%X cc=%d cf=%u: exp=%d got=%d\n",
                                           k, a, b, cc, cf, exp_cf, got_cf);
                                fails++;
                            }
                        }
                    }
                }
            }
        }
    }
    return fails;
}

int main(void) {
    static uint32_t stack[256];
    int fails = 0;
    g_esp = (uint32_t)(uintptr_t)&stack[250];

    for (uint32_t v = 0; v < 2; v++) {        /* both ways, so a default cannot pass */
        g_eax = v ? 7 : 0;
        took_je = -1;
        PUSH32(g_esp, RECOMP_RETADDR);
        outer();
        if (took_je != (int)v) {
            printf("FAIL tail: je after the helper's cmp %u, 7 went %d\n", g_eax, took_je);
            fails++;
        }
    }

    g_eax = 0;
    took_je = -1;
    PUSH32(g_esp, RECOMP_RETADDR);
    caller_nz();
    if (took_je != 0) { printf("FAIL call: je after the caller's cmp 0, 1 went %d\n", took_je); fails++; }

    fails += test_fast_paths();

    printf("flags selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
