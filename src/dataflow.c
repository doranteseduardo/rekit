/*
 * dataflow.c — Phase 8: Lightweight data flow analysis
 *
 * For each call site (BL instruction), traces backwards 5-15 instructions
 * to find what was loaded into argument registers (x0-x3). If a register
 * was loaded from .rodata via ADRP+ADD or LDR, records the source address.
 *
 * This answers: "what data does this function receive?" without emulation.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <capstone/capstone.h>

#define SLICE_WINDOW 15  /* instructions to look back */

static const char *sym_lookup(RekitCtx *ctx, uint64_t addr) {
    for (int i = 0; i < ctx->n_symbols; i++)
        if (ctx->symbols[i].value == addr) return ctx->symbols[i].name;
    return NULL;
}

/* Check if addr falls in .rodata */
static bool is_in_rodata(RekitCtx *ctx, uint64_t addr) {
    for (int i = 0; i < ctx->n_sections; i++) {
        if (strcmp(ctx->sections[i].name, ".rodata") == 0)
            return addr >= ctx->sections[i].vaddr &&
                   addr < ctx->sections[i].vaddr + ctx->sections[i].size;
    }
    return false;
}

/* Read a null-terminated string from file data at vaddr */
static bool read_rodata_str(RekitCtx *ctx, uint64_t vaddr, char *buf, size_t bufsz) {
    for (int i = 0; i < ctx->n_sections; i++) {
        SectionInfo *s = &ctx->sections[i];
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            uint64_t off = s->offset + (vaddr - s->vaddr);
            if (off >= ctx->data_len) return false;
            size_t maxread = ctx->data_len - off;
            if (maxread > bufsz - 1) maxread = bufsz - 1;
            const uint8_t *p = ctx->data + off;
            size_t len = 0;
            while (len < maxread && p[len] >= 0x20 && p[len] < 0x7F) len++;
            if (len < 4) return false;
            memcpy(buf, p, len);
            buf[len] = '\0';
            return true;
        }
    }
    return false;
}

void dataflow_analyze(RekitCtx *ctx) {
    if (ctx->arch != ARCH_ARM64) {
        /* Only ARM64 for now — x86 register tracking is more complex */
        add_note(ctx, "Dataflow: only ARM64 supported, skipping");
        return;
    }
    if (ctx->n_xrefs == 0) return;

    csh handle;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) return;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    ctx->arg_traces = calloc(MAX_ARG_TRACES, sizeof(ArgTrace));
    if (!ctx->arg_traces) { cs_close(&handle); return; }

    /* For each xref (call site), do a backward slice */
    for (int xi = 0; xi < ctx->n_xrefs && ctx->n_arg_traces < MAX_ARG_TRACES; xi++) {
        XrefInfo *xr = &ctx->xrefs[xi];
        uint64_t call_addr = xr->from_addr;

        /* Only analyze calls to named functions (skip sub_xxx) */
        if (strncmp(xr->to_func, "sub_", 4) == 0) continue;

        /* Find the code region */
        uint64_t file_off = 0;
        size_t max_sz = 0;
        bool found = false;
        for (int s = 0; s < ctx->n_sections; s++) {
            SectionInfo *sec = &ctx->sections[s];
            if (call_addr >= sec->vaddr && call_addr < sec->vaddr + sec->size) {
                uint64_t delta = call_addr - sec->vaddr;
                file_off = sec->offset + delta;
                max_sz = sec->size - delta;
                found = true;
                break;
            }
        }
        if (!found || file_off < SLICE_WINDOW * 4) continue;

        /* Disassemble SLICE_WINDOW instructions before the call */
        uint64_t start_addr = call_addr - SLICE_WINDOW * 4;
        uint64_t start_off = file_off - SLICE_WINDOW * 4;
        size_t code_sz = (SLICE_WINDOW + 1) * 4;
        if (start_off + code_sz > ctx->data_len) continue;

        cs_insn *insn;
        size_t count = cs_disasm(handle, ctx->data + start_off, code_sz,
                                 start_addr, SLICE_WINDOW + 1, &insn);
        if (count == 0) continue;

        /* Track: for each arg register (x0-x3), trace what was loaded */
        ArgTrace *at = &ctx->arg_traces[ctx->n_arg_traces];
        at->call_addr = call_addr;
        snprintf(at->callee, sizeof(at->callee), "%s", xr->to_func);
        snprintf(at->caller, sizeof(at->caller), "%s", xr->from_func);
        at->n_args = 0;

        /* Track ADRP page values per register */
        uint64_t adrp_page[32] = {0};

        for (size_t i = 0; i < count; i++) {
            cs_insn *in = &insn[i];
            cs_arm64 *arm = &in->detail->arm64;

            if (in->address >= call_addr) break;

            /* ADRP Xn, #page */
            if (in->id == ARM64_INS_ADRP && arm->op_count >= 2) {
                int rd = arm->operands[0].reg - ARM64_REG_X0;
                if (rd >= 0 && rd < 32 && arm->operands[1].type == ARM64_OP_IMM)
                    adrp_page[rd] = arm->operands[1].imm;
            }

            /* ADD Xn, Xm, #offset (completes ADRP+ADD pattern) */
            if (in->id == ARM64_INS_ADD && arm->op_count >= 3 &&
                arm->operands[2].type == ARM64_OP_IMM) {
                int rd = arm->operands[0].reg - ARM64_REG_X0;
                int rs = arm->operands[1].reg - ARM64_REG_X0;
                if (rd >= 0 && rd < 32 && rs >= 0 && rs < 32 && adrp_page[rs]) {
                    uint64_t full_addr = adrp_page[rs] + arm->operands[2].imm;
                    adrp_page[rd] = 0; /* consumed */

                    if (rd < 4 && at->n_args < 4) {
                        int ai = at->n_args++;
                        at->args[ai].reg = rd;
                        at->args[ai].rodata_addr = full_addr;
                        at->args[ai].is_rodata = is_in_rodata(ctx, full_addr);

                        char strbuf[80];
                        if (at->args[ai].is_rodata && read_rodata_str(ctx, full_addr, strbuf, sizeof(strbuf))) {
                            if (strlen(strbuf) > 60)
                                snprintf(at->args[ai].summary, sizeof(at->args[ai].summary),
                                         "x%d <- .rodata 0x%lx \"%.56s...\"", rd,
                                         (unsigned long)full_addr, strbuf);
                            else
                                snprintf(at->args[ai].summary, sizeof(at->args[ai].summary),
                                         "x%d <- .rodata 0x%lx \"%s\"", rd,
                                         (unsigned long)full_addr, strbuf);
                        } else {
                            snprintf(at->args[ai].summary, sizeof(at->args[ai].summary),
                                     "x%d <- addr 0x%lx%s", rd,
                                     (unsigned long)full_addr,
                                     at->args[ai].is_rodata ? " (.rodata)" : "");
                        }
                    }
                }
            }

            /* MOV Xn, #imm — immediate constant */
            if ((in->id == ARM64_INS_MOV || in->id == ARM64_INS_MOVZ) &&
                arm->op_count >= 2 && arm->operands[1].type == ARM64_OP_IMM) {
                int rd = arm->operands[0].reg - ARM64_REG_X0;
                if (rd < 0) rd = arm->operands[0].reg - ARM64_REG_W0;
                if (rd >= 0 && rd < 4 && at->n_args < 4) {
                    int ai = at->n_args++;
                    at->args[ai].reg = rd;
                    at->args[ai].imm_value = arm->operands[1].imm;
                    snprintf(at->args[ai].summary, sizeof(at->args[ai].summary),
                             "x%d <- 0x%lx (%lu)", rd,
                             (unsigned long)arm->operands[1].imm,
                             (unsigned long)arm->operands[1].imm);
                }
            }
        }

        if (at->n_args > 0)
            ctx->n_arg_traces++;

        cs_free(insn, count);
    }

    cs_close(&handle);

    if (ctx->n_arg_traces > 0)
        add_note(ctx, "Dataflow: %d call sites traced with argument sources", ctx->n_arg_traces);
}
