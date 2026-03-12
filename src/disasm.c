/*
 * disasm.c — Phase 2: Disassembly and control flow analysis
 *
 * Uses Capstone to disassemble executable sections, extract call targets,
 * build cross-references, and identify function boundaries.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <capstone/capstone.h>

/* ── Architecture mapping ───────────────────────────────────────────── */

static bool get_cs_arch(Arch arch, cs_arch *cs_a, cs_mode *cs_m) {
    switch (arch) {
        case ARCH_ARM64:
            *cs_a = CS_ARCH_ARM64; *cs_m = CS_MODE_ARM; return true;
        case ARCH_ARM32:
            *cs_a = CS_ARCH_ARM; *cs_m = CS_MODE_ARM; return true;
        case ARCH_X86_64:
            *cs_a = CS_ARCH_X86; *cs_m = CS_MODE_64; return true;
        case ARCH_X86:
            *cs_a = CS_ARCH_X86; *cs_m = CS_MODE_32; return true;
        default:
            return false;
    }
}

/* ── Lookup symbol name by address ──────────────────────────────────── */

static const char *sym_name_at(RekitCtx *ctx, uint64_t addr) {
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (ctx->symbols[i].value == addr)
            return ctx->symbols[i].name;
    }
    return NULL;
}

/* ── Find section containing an address ─────────────────────────────── */


/* ── Disassemble all executable sections ────────────────────────────── */

void disasm_analyze(RekitCtx *ctx) {
    cs_arch cs_a;
    cs_mode cs_m;

    if (!get_cs_arch(ctx->arch, &cs_a, &cs_m)) {
        add_note(ctx, "Disassembly: unsupported architecture %s", ctx->arch_str);
        return;
    }

    csh handle;
    if (cs_open(cs_a, cs_m, &handle) != CS_ERR_OK) {
        add_note(ctx, "Disassembly: failed to initialise Capstone");
        return;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    /* First pass: register all exported/JNI symbols as known functions */
    for (int i = 0; i < ctx->n_symbols; i++) {
        if ((ctx->symbols[i].is_export || ctx->symbols[i].is_jni) &&
            ctx->n_functions < MAX_FUNCTIONS) {
            FuncInfo *fi = &ctx->functions[ctx->n_functions++];
            snprintf(fi->name, sizeof(fi->name), "%s", ctx->symbols[i].name);
            fi->addr = ctx->symbols[i].value;
            fi->size = ctx->symbols[i].size;
            fi->is_entry = ctx->symbols[i].is_jni;
        }
    }

    /* Second pass: disassemble executable sections, extract calls */
    for (int s = 0; s < ctx->n_sections; s++) {
        SectionInfo *sec = &ctx->sections[s];
        if (!sec->executable || sec->size == 0) continue;
        if (sec->offset + sec->size > ctx->data_len) continue;

        const uint8_t *code = ctx->data + sec->offset;
        size_t code_size = sec->size;
        uint64_t base_addr = sec->vaddr;

        cs_insn *insn;
        size_t count = cs_disasm(handle, code, code_size, base_addr, 0, &insn);

        for (size_t i = 0; i < count; i++) {
            cs_insn *in = &insn[i];
            bool is_call = false;
            uint64_t target = 0;

            /* Architecture-specific call detection */
            if (ctx->arch == ARCH_ARM64) {
                if (in->id == ARM64_INS_BL) {
                    is_call = true;
                    cs_arm64 *arm64 = &in->detail->arm64;
                    if (arm64->op_count > 0 && arm64->operands[0].type == ARM64_OP_IMM)
                        target = arm64->operands[0].imm;
                }
            } else if (ctx->arch == ARCH_X86_64 || ctx->arch == ARCH_X86) {
                if (in->id == X86_INS_CALL) {
                    is_call = true;
                    cs_x86 *x86 = &in->detail->x86;
                    if (x86->op_count > 0 && x86->operands[0].type == X86_OP_IMM)
                        target = x86->operands[0].imm;
                }
            } else if (ctx->arch == ARCH_ARM32) {
                if (in->id == ARM_INS_BL || in->id == ARM_INS_BLX) {
                    is_call = true;
                    cs_arm *arm = &in->detail->arm;
                    if (arm->op_count > 0 && arm->operands[0].type == ARM_OP_IMM)
                        target = arm->operands[0].imm;
                }
            }

            if (!is_call || target == 0) continue;

            /* Record cross-reference */
            if (ctx->n_xrefs < MAX_XREFS) {
                XrefInfo *xr = &ctx->xrefs[ctx->n_xrefs++];
                xr->from_addr = in->address;
                xr->to_addr = target;
                snprintf(xr->type, sizeof(xr->type), "CALL");

                const char *to_name = sym_name_at(ctx, target);
                if (to_name)
                    snprintf(xr->to_func, sizeof(xr->to_func), "%s", to_name);
                else
                    snprintf(xr->to_func, sizeof(xr->to_func), "sub_%lx", (unsigned long)target);

                /* Try to find which function this call is inside */
                const char *from_name = NULL;
                uint64_t best_dist = UINT64_MAX;
                for (int f = 0; f < ctx->n_functions; f++) {
                    if (ctx->functions[f].addr <= in->address &&
                        in->address - ctx->functions[f].addr < best_dist) {
                        best_dist = in->address - ctx->functions[f].addr;
                        from_name = ctx->functions[f].name;
                    }
                }
                if (from_name)
                    snprintf(xr->from_func, sizeof(xr->from_func), "%s", from_name);
                else
                    snprintf(xr->from_func, sizeof(xr->from_func), "0x%lx", (unsigned long)in->address);
            }

            /* Discover new functions */
            bool known = false;
            for (int f = 0; f < ctx->n_functions; f++) {
                if (ctx->functions[f].addr == target) {
                    ctx->functions[f].n_calls++;
                    known = true;
                    break;
                }
            }
            if (!known && ctx->n_functions < MAX_FUNCTIONS) {
                FuncInfo *fi = &ctx->functions[ctx->n_functions++];
                const char *name = sym_name_at(ctx, target);
                if (name)
                    snprintf(fi->name, sizeof(fi->name), "%s", name);
                else
                    snprintf(fi->name, sizeof(fi->name), "sub_%lx", (unsigned long)target);
                fi->addr = target;
                fi->n_calls = 1;
                fi->is_entry = false;
            }
        }

        cs_free(insn, count);
    }

    cs_close(&handle);

    add_note(ctx, "Disassembly: %d functions discovered, %d cross-references",
             ctx->n_functions, ctx->n_xrefs);
}
