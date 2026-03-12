/*
 * report.c — Phase 4: Structured report output
 *
 * Prints coloured terminal report of all analysis phases.
 * Self-contained, no external dependencies.
 */
#include "rekit.h"
#include <stdio.h>
#include <string.h>

/* ── Colour ─────────────────────────────────────────────────────────── */

#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_DIM     "\033[2m"
#define C_RED     "\033[31m"
#define C_GREEN   "\033[32m"
#define C_YELLOW  "\033[33m"
#define C_BLUE    "\033[34m"
#define C_MAGENTA "\033[35m"
#define C_CYAN    "\033[36m"
#define C_WHITE   "\033[37m"

#define RULE "═══════════════════════════════════════════════════════════════════"

/* ── Helpers ────────────────────────────────────────────────────────── */

static void header(const char *title) {
    printf("\n  " C_BOLD C_CYAN "%s" C_RESET "\n", title);
    printf("  ────────────────────────────────────────────────────────────\n");
}

static void subheader(const char *title) {
    printf("\n  " C_BOLD "%s" C_RESET "\n", title);
}

/* ── Report ─────────────────────────────────────────────────────────── */

void report_print(RekitCtx *ctx) {
    /* Banner */
    printf("\n  " C_CYAN RULE C_RESET "\n");
    printf("  " C_BOLD C_WHITE "  rekit" C_RESET C_DIM " — Binary Reverse Engineering Toolkit" C_RESET "\n");
    printf("  " C_CYAN RULE C_RESET "\n\n");

    /* File info */
    printf("  " C_DIM "File:    " C_RESET "%s\n", ctx->filepath);
    printf("  " C_DIM "Size:    " C_RESET "%zu bytes (%.1f KB)\n",
           ctx->data_len, (double)ctx->data_len/1024);
    printf("  " C_DIM "Format:  " C_RESET "%s %d-bit %s (%s)\n",
           ctx->format_str, ctx->bits, ctx->arch_str, ctx->type_str);
    printf("  " C_DIM "Endian:  " C_RESET "%s\n",
           ctx->is_little_endian ? "little" : "big");
    printf("  " C_DIM "Entropy: " C_RESET "%.4f (%s)\n",
           ctx->file_entropy, entropy_class_str(ctx->file_entropy));
    printf("  " C_DIM "SHA-256: " C_RESET "%s\n", ctx->sha256_hex);

    /* ── Phase 1: Sections ─────────────────────────────────────────── */
    if (ctx->n_sections > 0) {
        header("SECTIONS");
        printf("  %-22s %-10s %-14s %10s %8s  %-14s\n",
               "Name", "Type", "VAddr", "Size", "Entropy", "Class");
        for (int i = 0; i < ctx->n_sections; i++) {
            SectionInfo *s = &ctx->sections[i];
            const char *ecol = C_GREEN;
            if (s->entropy >= 7.0) ecol = C_RED;
            else if (s->entropy >= 5.0) ecol = C_YELLOW;

            printf("  %-22s %-10s 0x%-12lx %10lu %s%8.2f" C_RESET "  %-14s%s%s%s\n",
                   s->name[0] ? s->name : "(null)",
                   s->type == 1 ? "PROGBITS" : s->type == 3 ? "STRTAB" :
                   s->type == 8 ? "NOBITS" : s->type == 11 ? "DYNSYM" :
                   s->type == 4 ? "RELA" : s->type == 6 ? "DYNAMIC" :
                   s->type == 7 ? "NOTE" : "OTHER",
                   (unsigned long)s->vaddr, (unsigned long)s->size,
                   ecol, s->entropy,
                   entropy_class_str(s->entropy),
                   s->executable ? C_RED " X" C_RESET : "",
                   s->writable ? C_YELLOW " W" C_RESET : "",
                   "");
        }
    }

    /* ── Libraries ─────────────────────────────────────────────────── */
    if (ctx->n_libraries > 0) {
        printf("\n  " C_BOLD "Shared libraries:" C_RESET " ");
        for (int i = 0; i < ctx->n_libraries; i++)
            printf("%s%s", ctx->libraries[i], i < ctx->n_libraries-1 ? ", " : "");
        printf("\n");
    }

    /* ── Relocations ───────────────────────────────────────────────── */
    if (ctx->n_total_relocs > 0) {
        printf("\n  " C_BOLD C_GREEN "Relocations:" C_RESET " %d total (%d internal, %d external)\n",
               ctx->n_total_relocs, ctx->n_internal_relocs, ctx->n_external_relocs);
    }

    /* ── Phase 1: Crypto ───────────────────────────────────────────── */
    if (ctx->n_crypto > 0) {
        header("CRYPTO SIGNATURES");
        for (int i = 0; i < ctx->n_crypto; i++) {
            CryptoHit *c = &ctx->crypto[i];
            printf("  " C_RED "0x%-12lx" C_RESET " %-20s %s",
                   (unsigned long)c->offset, c->name, c->description);
            if (c->count > 1)
                printf(C_DIM " (%d occurrences)" C_RESET, c->count);
            printf("\n");
        }
    }

    /* ── Phase 2: JNI entry points ─────────────────────────────────── */
    int jni_shown = 0;
    for (int i = 0; i < ctx->n_functions; i++) {
        if (!ctx->functions[i].is_entry) continue;
        if (jni_shown == 0) header("JNI ENTRY POINTS");
        printf("  " C_CYAN "0x%-12lx" C_RESET "  %s\n",
               (unsigned long)ctx->functions[i].addr, ctx->functions[i].name);
        jni_shown++;
    }

    /* ── Phase 2: Top called functions ─────────────────────────────── */
    if (ctx->n_functions > 0) {
        /* Sort by call count (simple selection sort on top 30) */
        header("TOP CALLED FUNCTIONS");
        int shown = 0;
        bool used[MAX_FUNCTIONS] = {false};

        for (int rank = 0; rank < 30 && rank < ctx->n_functions; rank++) {
            int best = -1;
            for (int i = 0; i < ctx->n_functions; i++) {
                if (used[i]) continue;
                if (best < 0 || ctx->functions[i].n_calls > ctx->functions[best].n_calls)
                    best = i;
            }
            if (best < 0 || ctx->functions[best].n_calls == 0) break;
            used[best] = true;

            FuncInfo *f = &ctx->functions[best];
            printf("  %6dx  " C_CYAN "0x%-12lx" C_RESET "  %s\n",
                   f->n_calls, (unsigned long)f->addr, f->name);
            shown++;
        }
        printf("  " C_DIM "(%d functions total)" C_RESET "\n", ctx->n_functions);
    }

    /* ── Phase 2: Call cross-references (sample) ───────────────────── */
    if (ctx->n_xrefs > 0) {
        header("CROSS-REFERENCES (sample)");
        int shown = 0;
        /* Show xrefs from JNI functions first */
        for (int i = 0; i < ctx->n_xrefs && shown < 40; i++) {
            bool from_jni = false;
            for (int j = 0; j < ctx->n_functions; j++) {
                if (ctx->functions[j].is_entry &&
                    strncmp(ctx->xrefs[i].from_func, ctx->functions[j].name, strlen(ctx->functions[j].name)) == 0) {
                    from_jni = true;
                    break;
                }
            }
            if (!from_jni) continue;

            XrefInfo *x = &ctx->xrefs[i];
            printf("  " C_DIM "0x%-10lx" C_RESET " %-40s " C_YELLOW "→" C_RESET " %s\n",
                   (unsigned long)x->from_addr,
                   x->from_func, x->to_func);
            shown++;
        }
        printf("  " C_DIM "(%d total xrefs)" C_RESET "\n", ctx->n_xrefs);
    }

    /* ── Phase 3: Emulation stubs ──────────────────────────────────── */
    if (ctx->n_stubs > 0) {
        header("EMULATION HARNESS");

        /* Architecture info */
        const char *uc_arch = "UC_ARCH_ARM64", *uc_mode = "UC_MODE_ARM";
        switch (ctx->arch) {
            case ARCH_ARM64: uc_arch="UC_ARCH_ARM64"; uc_mode="UC_MODE_ARM"; break;
            case ARCH_ARM32: uc_arch="UC_ARCH_ARM"; uc_mode="UC_MODE_ARM"; break;
            case ARCH_X86_64: uc_arch="UC_ARCH_X86"; uc_mode="UC_MODE_64"; break;
            case ARCH_X86: uc_arch="UC_ARCH_X86"; uc_mode="UC_MODE_32"; break;
            default: break;
        }
        printf("  Arch: %s  Mode: %s\n", uc_arch, uc_mode);

        /* Memory layout */
        subheader("  Memory layout:");
        printf("  %-12s %-14s %-10s %s\n", "Region", "Address", "Size", "Purpose");
        printf("  %-12s 0x10000000     %-10s %s\n", "binary",   "8 MB",  "ELF LOAD segments");
        printf("  %-12s 0x80000000     %-10s %s\n", "stack",    "4 MB",  "Stack (grows down)");
        printf("  %-12s 0x90000000     %-10s %s\n", "heap",     "64 MB", "Bump allocator");
        printf("  %-12s 0xA0000000     %-10s %s\n", "tls",      "64 KB", "TLS slots");
        printf("  %-12s 0xC0000000     %-10s %s\n", "stubs",    "2 MB",  "BRK+RET trampolines");
        printf("  %-12s 0xD0000000     %-10s %s\n", "data",     "64 KB", "Input data");
        printf("  %-12s 0xE0000000     %-10s %s\n", "ret_trap", "4 KB",  "Return sentinel");

        /* Stub categories */
        subheader("  Stubs by category:");
        const char *cats[] = {"memory","string","threading","network","filesystem",
                              "crypto","time","system","locale","io","other",NULL};
        for (const char **cat = cats; *cat; cat++) {
            int count = 0, critical = 0;
            for (int i = 0; i < ctx->n_stubs; i++) {
                if (strcmp(ctx->stubs[i].category, *cat) == 0) {
                    count++;
                    if (ctx->stubs[i].critical) critical++;
                }
            }
            if (count == 0) continue;
            printf("  " C_YELLOW "%-14s" C_RESET " %3d stubs", *cat, count);
            if (critical > 0)
                printf("  " C_RED "(%d need real implementation)" C_RESET, critical);
            printf("\n");

            /* List the critical ones */
            if (critical > 0) {
                printf("  " C_DIM "               ");
                int printed = 0;
                for (int i = 0; i < ctx->n_stubs; i++) {
                    if (strcmp(ctx->stubs[i].category, *cat) != 0) continue;
                    if (!ctx->stubs[i].critical) continue;
                    if (printed > 0) printf(", ");
                    printf("%s", ctx->stubs[i].name);
                    printed++;
                    if (printed >= 8) { printf(" ..."); break; }
                }
                printf(C_RESET "\n");
            }
        }
    }

    /* ── Phase 1: Interesting strings (top 40) ─────────────────────── */
    if (ctx->n_strings > 0) {
        header("INTERESTING STRINGS");
        for (int i = 0; i < ctx->n_strings && i < 40; i++) {
            StringHit *s = &ctx->strings[i];
            char display[80];
            if (strlen(s->value) > 75) {
                memcpy(display, s->value, 72);
                strcpy(display + 72, "...");
            } else {
                strcpy(display, s->value);
            }
            printf("  " C_DIM "0x%-10lx" C_RESET " " C_MAGENTA "%-10s" C_RESET " %s\n",
                   (unsigned long)s->offset, s->category, display);
        }
        if (ctx->n_strings > 40)
            printf("  " C_DIM "... +%d more" C_RESET "\n", ctx->n_strings - 40);
        printf("  " C_DIM "(%d interesting / %d total strings)" C_RESET "\n",
               ctx->n_strings, ctx->n_total_strings);
    }

    /* ── Notes / warnings ──────────────────────────────────────────── */
    if (ctx->n_notes > 0) {
        header("NOTES");
        for (int i = 0; i < ctx->n_notes; i++)
            printf("  " C_YELLOW "!" C_RESET " %s\n", ctx->notes[i]);
    }

    printf("\n");
}
