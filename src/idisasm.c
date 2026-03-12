/*
 * idisasm.c — Phase 7: Interactive function disassembly
 *
 * Given a virtual address, disassembles the function starting there with:
 *   - Instruction-by-instruction output
 *   - Symbol resolution for call targets
 *   - Branch/call annotation
 *   - Register usage tracking for argument analysis
 *   - Function boundary detection (RET or next known function)
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <capstone/capstone.h>

#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_DIM     "\033[2m"
#define C_RED     "\033[31m"
#define C_GREEN   "\033[32m"
#define C_YELLOW  "\033[33m"
#define C_BLUE    "\033[34m"
#define C_MAGENTA "\033[35m"
#define C_CYAN    "\033[36m"

/* ── Find symbol name for address ───────────────────────────────────── */

static const char *find_symbol(RekitCtx *ctx, uint64_t addr) {
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (ctx->symbols[i].value == addr)
            return ctx->symbols[i].name;
    }
    /* Also check discovered functions */
    for (int i = 0; i < ctx->n_functions; i++) {
        if (ctx->functions[i].addr == addr)
            return ctx->functions[i].name;
    }
    return NULL;
}

/* ── Find section + offset for a vaddr ──────────────────────────────── */

static bool vaddr_to_file(RekitCtx *ctx, uint64_t vaddr,
                          uint64_t *file_offset, size_t *max_size) {
    for (int i = 0; i < ctx->n_sections; i++) {
        SectionInfo *s = &ctx->sections[i];
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            uint64_t delta = vaddr - s->vaddr;
            *file_offset = s->offset + delta;
            *max_size = s->size - delta;
            return true;
        }
    }
    return false;
}

/* ── Count callers of a given address ───────────────────────────────── */

static int count_callers(RekitCtx *ctx, uint64_t addr) {
    int count = 0;
    for (int i = 0; i < ctx->n_xrefs; i++) {
        if (ctx->xrefs[i].to_addr == addr) count++;
    }
    return count;
}

/* ── Disassemble one function ───────────────────────────────────────── */

void idisasm_function(RekitCtx *ctx, uint64_t addr, int max_insns) {
    cs_arch cs_a; cs_mode cs_m;

    switch (ctx->arch) {
        case ARCH_ARM64: cs_a = CS_ARCH_ARM64; cs_m = CS_MODE_ARM; break;
        case ARCH_ARM32: cs_a = CS_ARCH_ARM; cs_m = CS_MODE_ARM; break;
        case ARCH_X86_64: cs_a = CS_ARCH_X86; cs_m = CS_MODE_64; break;
        case ARCH_X86: cs_a = CS_ARCH_X86; cs_m = CS_MODE_32; break;
        default:
            fprintf(stderr, "[!] Unsupported architecture for disassembly\n");
            return;
    }

    csh handle;
    if (cs_open(cs_a, cs_m, &handle) != CS_ERR_OK) {
        fprintf(stderr, "[!] Capstone init failed\n");
        return;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    /* Find the code in the file */
    uint64_t file_off;
    size_t max_size;
    if (!vaddr_to_file(ctx, addr, &file_off, &max_size)) {
        fprintf(stderr, "[!] Address 0x%lx not found in any section\n", (unsigned long)addr);
        cs_close(&handle);
        return;
    }

    const uint8_t *code = ctx->data + file_off;
    if (max_insns <= 0) max_insns = 200;

    /* Find function name */
    const char *func_name = find_symbol(ctx, addr);
    int n_callers = count_callers(ctx, addr);

    /* Header */
    printf("\n");
    printf(C_CYAN "  ═══════════════════════════════════════════════════════════\n" C_RESET);
    if (func_name)
        printf(C_BOLD "  %s" C_RESET " at " C_CYAN "0x%lx" C_RESET, func_name, (unsigned long)addr);
    else
        printf(C_BOLD "  sub_%lx" C_RESET, (unsigned long)addr);
    if (n_callers > 0)
        printf(C_DIM "  (%d callers)" C_RESET, n_callers);
    printf("\n");
    printf(C_CYAN "  ═══════════════════════════════════════════════════════════\n" C_RESET);

    /* Show callers */
    if (n_callers > 0 && n_callers <= 10) {
        printf(C_DIM "  Called from:" C_RESET "\n");
        for (int i = 0; i < ctx->n_xrefs && n_callers > 0; i++) {
            if (ctx->xrefs[i].to_addr == addr) {
                printf(C_DIM "    0x%-10lx  %s" C_RESET "\n",
                       (unsigned long)ctx->xrefs[i].from_addr,
                       ctx->xrefs[i].from_func);
            }
        }
        printf("\n");
    }

    /* Disassemble */
    cs_insn *insn;
    size_t count = cs_disasm(handle, code, max_size, addr, max_insns, &insn);

    bool hit_ret = false;
    for (size_t i = 0; i < count; i++) {
        cs_insn *in = &insn[i];
        uint64_t iaddr = in->address;

        /* Check if any symbol starts at this address (inline label) */
        const char *label = (i > 0) ? find_symbol(ctx, iaddr) : NULL;
        if (label) {
            printf("\n" C_YELLOW "  ; ---- %s ----" C_RESET "\n", label);
        }

        /* Address and hex bytes */
        printf("  " C_DIM "0x%08lx" C_RESET "  ", (unsigned long)iaddr);

        /* Hex bytes (up to 4 bytes for ARM, 15 for x86) */
        char hexbuf[48] = {0};
        for (int b = 0; b < in->size && b < 8; b++)
            sprintf(hexbuf + b*3, "%02x ", in->bytes[b]);
        printf("%-24s", hexbuf);

        /* Mnemonic + operands */
        bool is_call = false;
        bool is_ret = false;
        bool is_branch = false;
        uint64_t call_target = 0;

        if (ctx->arch == ARCH_ARM64) {
            is_call = (in->id == ARM64_INS_BL);
            is_ret = (in->id == ARM64_INS_RET);
            is_branch = (in->id == ARM64_INS_B || in->id == ARM64_INS_CBZ ||
                         in->id == ARM64_INS_CBNZ || in->id == ARM64_INS_TBZ ||
                         in->id == ARM64_INS_TBNZ);
            if (is_call && in->detail->arm64.op_count > 0 &&
                in->detail->arm64.operands[0].type == ARM64_OP_IMM)
                call_target = in->detail->arm64.operands[0].imm;
            /* Detect b.cond as branch */
            if (in->id >= ARM64_INS_B && in->id <= ARM64_INS_BL)
                is_branch = true;
        } else if (ctx->arch == ARCH_X86_64 || ctx->arch == ARCH_X86) {
            is_call = (in->id == X86_INS_CALL);
            is_ret = (in->id == X86_INS_RET);
            is_branch = (in->id >= X86_INS_JAE && in->id <= X86_INS_JS) ||
                        in->id == X86_INS_JMP;
            if (is_call && in->detail->x86.op_count > 0 &&
                in->detail->x86.operands[0].type == X86_OP_IMM)
                call_target = in->detail->x86.operands[0].imm;
        } else if (ctx->arch == ARCH_ARM32) {
            is_call = (in->id == ARM_INS_BL || in->id == ARM_INS_BLX);
            is_ret = (in->id == ARM_INS_BX &&
                      in->detail->arm.op_count > 0 &&
                      in->detail->arm.operands[0].reg == ARM_REG_LR);
            is_branch = (in->id == ARM_INS_B);
            if (is_call && in->detail->arm.op_count > 0 &&
                in->detail->arm.operands[0].type == ARM_OP_IMM)
                call_target = in->detail->arm.operands[0].imm;
        }

        /* Colour the mnemonic */
        const char *mcol = "";
        if (is_call) mcol = C_GREEN;
        else if (is_ret) mcol = C_RED;
        else if (is_branch) mcol = C_YELLOW;

        printf("%s%-8s%s %s", mcol, in->mnemonic, C_RESET, in->op_str);

        /* Annotate calls with symbol name */
        if (is_call && call_target) {
            const char *target_name = find_symbol(ctx, call_target);
            if (target_name)
                printf("    " C_GREEN "; → %s" C_RESET, target_name);
            else
                printf("    " C_DIM "; → sub_%lx" C_RESET, (unsigned long)call_target);
        }

        /* Annotate branches */
        if (is_branch && !is_call) {
            /* Try to extract immediate target from operand string */
            /* Already visible in op_str, just colour it */
        }

        /* Annotate RET */
        if (is_ret) {
            printf("    " C_RED "; ← return" C_RESET);
            hit_ret = true;
        }

        printf("\n");

        /* Stop at RET (but allow one more for branch delay) */
        if (hit_ret && !is_ret) break;
    }

    printf(C_DIM "\n  (%zu instructions disassembled)" C_RESET "\n\n", count);
    cs_free(insn, count);
    cs_close(&handle);
}
