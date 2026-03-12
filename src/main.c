#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void usage(const char *prog) {
    fprintf(stderr,
        "rekit — Binary Reverse Engineering Toolkit\n\n"
        "Usage: %s <binary> [options]\n\n"
        "Options:\n"
        "  -v               Verbose\n"
        "  -g               Generate Unicorn harness\n"
        "  -d <addr>        Disassemble function at hex address\n"
        "  -n <count>       Max instructions (default 200)\n"
        "  -o <dir>         Harness output dir (default ./harness_out)\n"
        "  --json <file>    Export JSON report\n"
        "  --md <file>      Export Markdown report\n"
        "  --ghidra <file>  Export Ghidra annotation script\n"
        "  --diff <old.so>  Diff against older version\n",
        prog);
}

static RekitCtx *load_binary(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET);
    uint8_t *data = malloc(sz);
    if (!data || fread(data, 1, sz, fp) != (size_t)sz) { free(data); fclose(fp); return NULL; }
    fclose(fp);
    RekitCtx *ctx = calloc(1, sizeof(RekitCtx));
    ctx->filepath = path; ctx->data = data; ctx->data_len = sz;
    return ctx;
}

static void run_pipeline(RekitCtx *ctx) {
    recon_detect_format(ctx);
    recon_compute_hashes(ctx);
    recon_parse_elf(ctx);
    recon_scan_crypto(ctx);
    recon_extract_strings(ctx);
    disasm_analyze(ctx);
    emu_prepare(ctx);
    rodata_extract(ctx);
    asn1_deep_parse(ctx);
    dataflow_analyze(ctx);
    crypto_patterns_detect(ctx);
}

int main(int argc, char **argv) {
    if (argc < 2 || !strcmp(argv[1],"-h") || !strcmp(argv[1],"--help")) { usage(argv[0]); return argc<2; }

    const char *filepath = argv[1];
    bool gen_harness = false, do_disasm = false;
    uint64_t disasm_addr = 0;
    int disasm_max = 200;
    const char *harness_dir = "./harness_out";
    const char *json_path = NULL, *md_path = NULL, *ghidra_path = NULL, *diff_path = NULL;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i],"-v")) { /* verbose handled by context */ }
        else if (!strcmp(argv[i],"-g")) gen_harness = true;
        else if (!strcmp(argv[i],"-d") && i+1<argc) { disasm_addr = strtoull(argv[++i],NULL,16); do_disasm = true; }
        else if (!strcmp(argv[i],"-n") && i+1<argc) disasm_max = atoi(argv[++i]);
        else if (!strcmp(argv[i],"-o") && i+1<argc) harness_dir = argv[++i];
        else if (!strcmp(argv[i],"--json") && i+1<argc) json_path = argv[++i];
        else if (!strcmp(argv[i],"--md") && i+1<argc) md_path = argv[++i];
        else if (!strcmp(argv[i],"--ghidra") && i+1<argc) ghidra_path = argv[++i];
        else if (!strcmp(argv[i],"--diff") && i+1<argc) diff_path = argv[++i];
    }

    RekitCtx *ctx = load_binary(filepath);
    if (!ctx) { fprintf(stderr, "[!] Cannot open: %s\n", filepath); return 1; }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    run_pipeline(ctx);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double total = (t1.tv_sec-t0.tv_sec) + (t1.tv_nsec-t0.tv_nsec)/1e9;

    /* Interactive disassembly — skip report */
    if (do_disasm) { idisasm_function(ctx, disasm_addr, disasm_max); goto cleanup; }

    /* Full report */
    report_print(ctx);

    /* Rodata blobs */
    if (ctx->n_blobs > 0) {
        printf("\n  \033[1m\033[36mRODATA BLOBS\033[0m (%d)\n", ctx->n_blobs);
        printf("  ────────────────────────────────────────────────────────────\n");
        for (int i = 0; i < ctx->n_blobs && i < 30; i++) {
            const char *ec = ctx->blobs[i].entropy >= 7 ? "\033[31m" : ctx->blobs[i].entropy >= 5 ? "\033[33m" : "\033[32m";
            printf("  \033[31m0x%-12lx\033[0m %-20s %5zu B  %s%.1f\033[0m  %s\n",
                   (unsigned long)ctx->blobs[i].offset, ctx->blobs[i].type,
                   ctx->blobs[i].size, ec, ctx->blobs[i].entropy, ctx->blobs[i].detail);
        }
        if (ctx->n_blobs > 30) printf("  \033[2m... +%d more\033[0m\n", ctx->n_blobs - 30);
    }

    /* ASN.1 parsed structures */
    if (ctx->n_asn1_nodes > 0) {
        printf("\n  \033[1m\033[36mASN.1 STRUCTURES\033[0m (%d nodes)\n", ctx->n_asn1_nodes);
        printf("  ────────────────────────────────────────────────────────────\n");
        uint64_t last_blob = 0;
        for (int i = 0; i < ctx->n_asn1_nodes && i < 80; i++) {
            Asn1Node *n = &ctx->asn1_nodes[i];
            if (n->blob_offset != last_blob) {
                printf("\n  \033[33mblob @ 0x%lx:\033[0m\n", (unsigned long)n->blob_offset);
                last_blob = n->blob_offset;
            }
            printf("  %*s", n->depth * 2, "");
            printf("\033[36m%-14s\033[0m %4zu B  %s\n", n->tag_name, n->value_len, n->value_summary);
        }
    }

    /* Crypto pipelines */
    if (ctx->n_pipelines > 0) {
        printf("\n  \033[1m\033[36mCRYPTO PIPELINES\033[0m (%d)\n", ctx->n_pipelines);
        printf("  ────────────────────────────────────────────────────────────\n");
        for (int i = 0; i < ctx->n_pipelines; i++) {
            CryptoPipeline *p = &ctx->pipelines[i];
            printf("  \033[1m%s\033[0m in %s\n", p->name, p->caller);
            for (int s = 0; s < p->n_steps; s++)
                printf("    %d. \033[2m0x%-10lx\033[0m %s\n", s+1,
                       (unsigned long)p->steps[s].addr, p->steps[s].func);
        }
    }

    /* Data flow highlights (only rodata refs) */
    if (ctx->n_arg_traces > 0) {
        printf("\n  \033[1m\033[36mDATA FLOW — .rodata references\033[0m\n");
        printf("  ────────────────────────────────────────────────────────────\n");
        int shown = 0;
        for (int i = 0; i < ctx->n_arg_traces && shown < 30; i++) {
            ArgTrace *at = &ctx->arg_traces[i];
            for (int a = 0; a < at->n_args; a++) {
                if (!at->args[a].is_rodata) continue;
                printf("  \033[2m0x%-10lx\033[0m %s → %s\n",
                       (unsigned long)at->call_addr, at->callee, at->args[a].summary);
                shown++;
            }
        }
        if (shown == 0) printf("  (no .rodata references found in traced calls)\n");
    }

    printf("\n  \033[2mTotal: %.2fs\033[0m\n", total);

    /* Exports */
    if (json_path) { export_json(ctx, json_path); printf("  \033[2mJSON: %s\033[0m\n", json_path); }
    if (md_path) { export_markdown(ctx, md_path); printf("  \033[2mMarkdown: %s\033[0m\n", md_path); }
    if (ghidra_path) { export_ghidra(ctx, ghidra_path); printf("  \033[2mGhidra: %s\033[0m\n", ghidra_path); }
    if (gen_harness) { harness_generate(ctx, harness_dir); printf("  \033[2mHarness: %s/harness.c\033[0m\n", harness_dir); }

    /* Diff mode */
    if (diff_path) {
        RekitCtx *old = load_binary(diff_path);
        if (old) { run_pipeline(old); bindiff_run(ctx, old); free(old->symbols); free(old->data); free(old); }
        else fprintf(stderr, "[!] Cannot open old binary: %s\n", diff_path);
    }

    if (!json_path && !md_path && !ghidra_path && !gen_harness)
        printf("  \033[2mTip: --json/--md/--ghidra to export, -g for harness, -d 0x<addr> to disassemble\033[0m\n");
    printf("\n");

cleanup:
    free(ctx->symbols); free(ctx->arg_traces); free(ctx->asn1_nodes);
    free(ctx->data); free(ctx);
    return 0;
}
