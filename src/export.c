/*
 * export.c — Phase 11: Binary diff + Phase 12: Export (JSON, Markdown, Ghidra)
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ── Phase 11: Binary diff ──────────────────────────────────────────── */

void bindiff_run(RekitCtx *ctx_new, RekitCtx *ctx_old) {
    printf("\n  \033[1m\033[36mBINARY DIFF\033[0m\n");
    printf("  ────────────────────────────────────────────────────────────\n");
    printf("  Old: %s (%zu bytes)\n", ctx_old->filepath, ctx_old->data_len);
    printf("  New: %s (%zu bytes)\n", ctx_new->filepath, ctx_new->data_len);

    /* Compare sections */
    printf("\n  \033[1mSection changes:\033[0m\n");
    for (int i = 0; i < ctx_new->n_sections; i++) {
        SectionInfo *ns = &ctx_new->sections[i];
        bool found = false;
        for (int j = 0; j < ctx_old->n_sections; j++) {
            SectionInfo *os = &ctx_old->sections[j];
            if (strcmp(ns->name, os->name) != 0) continue;
            found = true;
            if (ns->size != os->size)
                printf("  \033[33m~\033[0m %-20s size %lu -> %lu (%+ld)\n",
                       ns->name, (unsigned long)os->size, (unsigned long)ns->size,
                       (long)ns->size - (long)os->size);
            if (ns->entropy != 0 && os->entropy != 0 &&
                (ns->entropy - os->entropy > 0.5 || os->entropy - ns->entropy > 0.5))
                printf("  \033[33m~\033[0m %-20s entropy %.2f -> %.2f\n",
                       ns->name, os->entropy, ns->entropy);
            break;
        }
        if (!found)
            printf("  \033[32m+\033[0m %-20s (new section, %lu bytes)\n",
                   ns->name, (unsigned long)ns->size);
    }
    for (int j = 0; j < ctx_old->n_sections; j++) {
        bool found = false;
        for (int i = 0; i < ctx_new->n_sections; i++)
            if (strcmp(ctx_new->sections[i].name, ctx_old->sections[j].name) == 0) { found = true; break; }
        if (!found)
            printf("  \033[31m-\033[0m %-20s (removed)\n", ctx_old->sections[j].name);
    }

    /* Compare crypto signatures */
    printf("\n  \033[1mCrypto changes:\033[0m\n");
    for (int i = 0; i < ctx_new->n_crypto; i++) {
        bool found = false;
        for (int j = 0; j < ctx_old->n_crypto; j++) {
            if (strcmp(ctx_new->crypto[i].name, ctx_old->crypto[j].name) == 0) {
                found = true;
                if (ctx_new->crypto[i].count != ctx_old->crypto[j].count)
                    printf("  \033[33m~\033[0m %-20s count %d -> %d\n",
                           ctx_new->crypto[i].name, ctx_old->crypto[j].count, ctx_new->crypto[i].count);
                if (ctx_new->crypto[i].offset != ctx_old->crypto[j].offset)
                    printf("  \033[33m~\033[0m %-20s moved 0x%lx -> 0x%lx\n",
                           ctx_new->crypto[i].name,
                           (unsigned long)ctx_old->crypto[j].offset,
                           (unsigned long)ctx_new->crypto[i].offset);
                break;
            }
        }
        if (!found)
            printf("  \033[32m+\033[0m %-20s at 0x%lx (new)\n",
                   ctx_new->crypto[i].name, (unsigned long)ctx_new->crypto[i].offset);
    }

    /* Compare symbol counts */
    printf("\n  \033[1mSymbol changes:\033[0m\n");
    printf("  Imports:  %d -> %d (%+d)\n", ctx_old->n_imports, ctx_new->n_imports,
           ctx_new->n_imports - ctx_old->n_imports);
    printf("  Exports:  %d -> %d (%+d)\n", ctx_old->n_exports, ctx_new->n_exports,
           ctx_new->n_exports - ctx_old->n_exports);
    printf("  JNI:      %d -> %d (%+d)\n", ctx_old->n_jni, ctx_new->n_jni,
           ctx_new->n_jni - ctx_old->n_jni);
    printf("  Relocs:   %d -> %d\n", ctx_old->n_total_relocs, ctx_new->n_total_relocs);

    /* Find new/removed exports */
    for (int i = 0; i < ctx_new->n_symbols; i++) {
        if (!ctx_new->symbols[i].is_export) continue;
        bool found = false;
        for (int j = 0; j < ctx_old->n_symbols; j++) {
            if (strcmp(ctx_new->symbols[i].name, ctx_old->symbols[j].name) == 0) { found = true; break; }
        }
        if (!found && ctx_new->symbols[i].is_jni)
            printf("  \033[32m+\033[0m JNI: %s at 0x%lx\n",
                   ctx_new->symbols[i].name, (unsigned long)ctx_new->symbols[i].value);
    }

    printf("\n");
}


/* ── Phase 12: JSON export ──────────────────────────────────────────── */

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        if (*s == '"') fputs("\\\"", f);
        else if (*s == '\\') fputs("\\\\", f);
        else if (*s == '\n') fputs("\\n", f);
        else if (*s == '\t') fputs("\\t", f);
        else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04x", *s);
        else fputc(*s, f);
    }
    fputc('"', f);
}

void export_json(RekitCtx *ctx, const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) { add_note(ctx, "JSON export failed: %s", path); return; }

    fprintf(f, "{\n");
    fprintf(f, "  \"file\": { \"path\": "); json_str(f, ctx->filepath);
    fprintf(f, ", \"size\": %zu, \"sha256\": \"%s\", \"entropy\": %.4f },\n",
            ctx->data_len, ctx->sha256_hex, ctx->file_entropy);
    fprintf(f, "  \"format\": { \"type\": \"%s\", \"arch\": \"%s\", \"bits\": %d },\n",
            ctx->format_str, ctx->arch_str, ctx->bits);

    /* Sections */
    fprintf(f, "  \"sections\": [\n");
    for (int i = 0; i < ctx->n_sections; i++) {
        SectionInfo *s = &ctx->sections[i];
        fprintf(f, "    { \"name\": "); json_str(f, s->name);
        fprintf(f, ", \"vaddr\": %lu, \"size\": %lu, \"entropy\": %.4f, \"exec\": %s, \"write\": %s }%s\n",
                (unsigned long)s->vaddr, (unsigned long)s->size, s->entropy,
                s->executable ? "true" : "false", s->writable ? "true" : "false",
                i < ctx->n_sections-1 ? "," : "");
    }
    fprintf(f, "  ],\n");

    /* Crypto */
    fprintf(f, "  \"crypto\": [\n");
    for (int i = 0; i < ctx->n_crypto; i++) {
        fprintf(f, "    { \"name\": \"%s\", \"offset\": %lu, \"count\": %d, \"desc\": ",
                ctx->crypto[i].name, (unsigned long)ctx->crypto[i].offset, ctx->crypto[i].count);
        json_str(f, ctx->crypto[i].description);
        fprintf(f, " }%s\n", i < ctx->n_crypto-1 ? "," : "");
    }
    fprintf(f, "  ],\n");

    /* Pipelines */
    fprintf(f, "  \"pipelines\": [\n");
    for (int i = 0; i < ctx->n_pipelines; i++) {
        CryptoPipeline *p = &ctx->pipelines[i];
        fprintf(f, "    { \"name\": \"%s\", \"caller\": ", p->name);
        json_str(f, p->caller);
        fprintf(f, ", \"start\": %lu, \"end\": %lu, \"steps\": [",
                (unsigned long)p->start_addr, (unsigned long)p->end_addr);
        for (int s = 0; s < p->n_steps; s++) {
            fprintf(f, "{ \"addr\": %lu, \"func\": ", (unsigned long)p->steps[s].addr);
            json_str(f, p->steps[s].func);
            fprintf(f, " }%s", s < p->n_steps-1 ? ", " : "");
        }
        fprintf(f, "] }%s\n", i < ctx->n_pipelines-1 ? "," : "");
    }
    fprintf(f, "  ],\n");

    /* JNI entry points */
    fprintf(f, "  \"jni_entries\": [\n");
    int jni_i = 0;
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (!ctx->symbols[i].is_jni) continue;
        fprintf(f, "    { \"name\": \"%s\", \"addr\": %lu }%s\n",
                ctx->symbols[i].name, (unsigned long)ctx->symbols[i].value,
                (jni_i < ctx->n_jni-1) ? "," : "");
        jni_i++;
    }
    fprintf(f, "  ],\n");

    /* Stubs summary */
    fprintf(f, "  \"stubs\": { \"total\": %d, \"imports\": %d, \"exports\": %d, "
            "\"internal_relocs\": %d, \"external_relocs\": %d },\n",
            ctx->n_stubs, ctx->n_imports, ctx->n_exports,
            ctx->n_internal_relocs, ctx->n_external_relocs);

    /* Notes */
    fprintf(f, "  \"notes\": [\n");
    for (int i = 0; i < ctx->n_notes; i++) {
        fprintf(f, "    "); json_str(f, ctx->notes[i]);
        fprintf(f, "%s\n", i < ctx->n_notes-1 ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
}


/* ── Phase 12: Markdown export ──────────────────────────────────────── */

void export_markdown(RekitCtx *ctx, const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return;

    const char *bn = strrchr(ctx->filepath, '/');
    bn = bn ? bn + 1 : ctx->filepath;

    fprintf(f, "# Binary Analysis: %s\n\n", bn);
    fprintf(f, "| Field | Value |\n|---|---|\n");
    fprintf(f, "| Size | %zu bytes |\n", ctx->data_len);
    fprintf(f, "| Format | %s %d-bit %s |\n", ctx->format_str, ctx->bits, ctx->arch_str);
    fprintf(f, "| Type | %s |\n", ctx->type_str);
    fprintf(f, "| Entropy | %.4f (%s) |\n", ctx->file_entropy, entropy_class_str(ctx->file_entropy));
    fprintf(f, "| SHA-256 | `%s` |\n\n", ctx->sha256_hex);

    /* Sections */
    fprintf(f, "## Sections\n\n");
    fprintf(f, "| Name | Type | VAddr | Size | Entropy | Class |\n");
    fprintf(f, "|------|------|-------|------|---------|-------|\n");
    for (int i = 0; i < ctx->n_sections; i++) {
        SectionInfo *s = &ctx->sections[i];
        fprintf(f, "| %s | 0x%x | 0x%lx | %lu | %.2f | %s |\n",
                s->name[0] ? s->name : "(null)", s->type,
                (unsigned long)s->vaddr, (unsigned long)s->size,
                s->entropy, entropy_class_str(s->entropy));
    }

    /* Crypto pipelines */
    if (ctx->n_pipelines > 0) {
        fprintf(f, "\n## Crypto Pipelines\n\n");
        for (int i = 0; i < ctx->n_pipelines; i++) {
            CryptoPipeline *p = &ctx->pipelines[i];
            fprintf(f, "### %s\n\n", p->name);
            fprintf(f, "**Caller:** `%s`  \n", p->caller);
            fprintf(f, "**Range:** `0x%lx` - `0x%lx`\n\n",
                    (unsigned long)p->start_addr, (unsigned long)p->end_addr);
            fprintf(f, "| Step | Address | Function |\n|------|---------|----------|\n");
            for (int s = 0; s < p->n_steps; s++)
                fprintf(f, "| %d | 0x%lx | `%s` |\n", s+1,
                        (unsigned long)p->steps[s].addr, p->steps[s].func);
            fprintf(f, "\n");
        }
    }

    /* Data flow highlights */
    if (ctx->n_arg_traces > 0) {
        fprintf(f, "\n## Key Data Flow (rodata references)\n\n");
        fprintf(f, "| Call Site | Function | Argument | Source |\n");
        fprintf(f, "|-----------|----------|----------|--------|\n");
        for (int i = 0; i < ctx->n_arg_traces; i++) {
            ArgTrace *at = &ctx->arg_traces[i];
            for (int a = 0; a < at->n_args; a++) {
                if (!at->args[a].is_rodata) continue;
                fprintf(f, "| 0x%lx | `%s` | x%d | `0x%lx` (.rodata) |\n",
                        (unsigned long)at->call_addr, at->callee,
                        at->args[a].reg, (unsigned long)at->args[a].rodata_addr);
            }
        }
    }

    /* Notes */
    if (ctx->n_notes > 0) {
        fprintf(f, "\n## Notes\n\n");
        for (int i = 0; i < ctx->n_notes; i++)
            fprintf(f, "- %s\n", ctx->notes[i]);
    }

    fclose(f);
}


/* ── Phase 12: Ghidra script export ─────────────────────────────────── */

void export_ghidra(RekitCtx *ctx, const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return;

    fprintf(f,
"# rekit_annotations.py — Ghidra script (run via Script Manager)\n"
"# Auto-generated by rekit for %s\n"
"#\n"
"# Annotates: JNI entry points, crypto functions, anti-tamper functions,\n"
"# crypto pipeline ranges, data flow notes.\n"
"#\n"
"# Usage: Open binary in Ghidra, then Window > Script Manager > Run this script\n\n"
"from ghidra.program.model.symbol import SourceType\n"
"from ghidra.program.model.listing import CodeUnit\n\n"
"fm = currentProgram.getFunctionManager()\n"
"listing = currentProgram.getListing()\n"
"space = currentProgram.getAddressFactory().getDefaultAddressSpace()\n\n"
"def addr(offset):\n"
"    return space.getAddress(offset)\n\n"
"def comment(offset, text):\n"
"    cu = listing.getCodeUnitAt(addr(offset))\n"
"    if cu:\n"
"        cu.setComment(CodeUnit.EOL_COMMENT, text)\n\n"
"def label(offset, name):\n"
"    createLabel(addr(offset), name, True)\n\n",
    ctx->filepath);

    fprintf(f, "# ── JNI Entry Points ──\n");
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (!ctx->symbols[i].is_jni) continue;
        fprintf(f, "label(0x%lx, \"%s\")\n",
                (unsigned long)ctx->symbols[i].value, ctx->symbols[i].name);
        fprintf(f, "comment(0x%lx, \"[REKIT] JNI entry point\")\n",
                (unsigned long)ctx->symbols[i].value);
    }

    /* Anti-tamper functions */
    fprintf(f, "\n# ── Anti-tamper / Licensing ──\n");
    const char *suspicious[] = {
        "isSafe", "isRoot", "isDebug", "checkRoot", "isEmulator",
        "hR", "updateCtr", "UnlockBundle", "UnlockComponent",
        "getLic", "getRemaining", "isUnlimited", NULL
    };
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (ctx->symbols[i].value == 0) continue;
        for (const char **p = suspicious; *p; p++) {
            if (strstr(ctx->symbols[i].name, *p)) {
                fprintf(f, "comment(0x%lx, \"[REKIT] Anti-tamper/license — consider bypass\")\n",
                        (unsigned long)ctx->symbols[i].value);
                break;
            }
        }
    }

    /* Crypto pipelines */
    if (ctx->n_pipelines > 0) {
        fprintf(f, "\n# ── Crypto Pipelines ──\n");
        for (int i = 0; i < ctx->n_pipelines; i++) {
            CryptoPipeline *p = &ctx->pipelines[i];
            fprintf(f, "comment(0x%lx, \"[REKIT] %s START — %s\")\n",
                    (unsigned long)p->start_addr, p->name, p->caller);
            for (int s = 0; s < p->n_steps; s++)
                fprintf(f, "comment(0x%lx, \"[REKIT] %s step %d: %s\")\n",
                        (unsigned long)p->steps[s].addr, p->name, s+1, p->steps[s].func);
        }
    }

    /* Data flow annotations */
    if (ctx->n_arg_traces > 0) {
        fprintf(f, "\n# ── Data Flow (rodata references) ──\n");
        for (int i = 0; i < ctx->n_arg_traces; i++) {
            ArgTrace *at = &ctx->arg_traces[i];
            for (int a = 0; a < at->n_args; a++) {
                if (at->args[a].summary[0])
                    fprintf(f, "comment(0x%lx, \"[REKIT] %s -> %s\")\n",
                            (unsigned long)at->call_addr, at->callee, at->args[a].summary);
            }
        }
    }

    fprintf(f, "\nprint(\"[rekit] Annotations applied.\")\n");
    fclose(f);
}
