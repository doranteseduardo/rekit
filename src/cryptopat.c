/*
 * cryptopat.c — Phase 10: Crypto pipeline pattern detection
 *
 * Scans the cross-reference graph for known call sequences that indicate
 * cryptographic operations: AES setup+decrypt, RSA import+decrypt, etc.
 * Reports complete pipelines with addresses.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── Pattern definitions ────────────────────────────────────────────── */

typedef struct {
    const char *name;
    const char *steps[8]; /* substrings to match in call sequence */
    int n_steps;
} CryptoPattern;

static const CryptoPattern patterns[] = {
    { "AES-CBC pipeline",
      {"CryptAlgorithm", "CipherMode", "SetEncodedKey", "SetEncodedIV", "decrypt", NULL, NULL, NULL}, 5 },
    { "AES-CBC encrypt",
      {"CryptAlgorithm", "CipherMode", "SetEncodedKey", "SetEncodedIV", "encrypt", NULL, NULL, NULL}, 5 },
    { "RSA decrypt chain",
      {"ImportPublicKey", "decrypt", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "RSA sign chain",
      {"ImportPublicKey", "Sign", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "RSA DecryptBd",
      {"ImportPublicKey", "DecryptBd", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "ECDSA verify",
      {"EccPublicKey", "VerifyHash", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "ECDSA sign",
      {"GenEccKey", "SignHash", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "HMAC pipeline",
      {"SetHmacKey", "Hmac", NULL, NULL, NULL, NULL, NULL, NULL}, 2 },
    { "Hash pipeline",
      {"HashBegin", "HashMore", "HashFinal", NULL, NULL, NULL, NULL, NULL}, 3 },
    { "PBKDF2 derivation",
      {"Pbkdf", NULL, NULL, NULL, NULL, NULL, NULL, NULL}, 1 },
    { "CMS/PKCS#7 sign",
      {"OpaqueSign", NULL, NULL, NULL, NULL, NULL, NULL, NULL}, 1 },
    { "Chilkat license",
      {"UnlockBundle", NULL, NULL, NULL, NULL, NULL, NULL, NULL}, 1 },
};
#define N_PATTERNS (sizeof(patterns)/sizeof(patterns[0]))

/* ── Find xrefs from a given function, sorted by address ────────────── */

typedef struct { uint64_t addr; char callee[128]; } SortedCall;

static int cmp_call(const void *a, const void *b) {
    return ((const SortedCall*)a)->addr < ((const SortedCall*)b)->addr ? -1 :
           ((const SortedCall*)a)->addr > ((const SortedCall*)b)->addr ? 1 : 0;
}

void crypto_patterns_detect(RekitCtx *ctx) {
    if (ctx->n_xrefs == 0) return;

    /* Group xrefs by caller function */
    /* Simple approach: for each unique caller, collect its calls in order */

    /* Find unique callers */
    char callers[256][256];
    int n_callers = 0;
    for (int i = 0; i < ctx->n_xrefs && n_callers < 256; i++) {
        bool found = false;
        for (int j = 0; j < n_callers; j++) {
            if (strcmp(callers[j], ctx->xrefs[i].from_func) == 0) { found = true; break; }
        }
        if (!found)
            snprintf(callers[n_callers++], 256, "%s", ctx->xrefs[i].from_func);
    }

    /* For each caller, collect calls in address order and match patterns */
    SortedCall *calls = calloc(ctx->n_xrefs, sizeof(SortedCall));
    if (!calls) return;

    for (int ci = 0; ci < n_callers; ci++) {
        int n_calls = 0;
        for (int x = 0; x < ctx->n_xrefs; x++) {
            if (strcmp(ctx->xrefs[x].from_func, callers[ci]) != 0) continue;
            calls[n_calls].addr = ctx->xrefs[x].from_addr;
            snprintf(calls[n_calls].callee, sizeof(calls[n_calls].callee),
                     "%s", ctx->xrefs[x].to_func);
            n_calls++;
        }
        if (n_calls < 2) continue;
        qsort(calls, n_calls, sizeof(SortedCall), cmp_call);

        /* Try each pattern */
        for (size_t pi = 0; pi < N_PATTERNS; pi++) {
            const CryptoPattern *pat = &patterns[pi];

            /* Sliding window: find first step match, then look for rest in order */
            for (int start = 0; start <= n_calls - pat->n_steps; start++) {
                int step = 0;
                int match_idx[8] = {0};

                for (int k = start; k < n_calls && step < pat->n_steps; k++) {
                    if (strstr(calls[k].callee, pat->steps[step])) {
                        match_idx[step] = k;
                        step++;
                    }
                }

                if (step == pat->n_steps && ctx->n_pipelines < MAX_PIPELINES) {
                    CryptoPipeline *cp = &ctx->pipelines[ctx->n_pipelines];

                    /* Check if we already recorded this exact pipeline */
                    bool dup = false;
                    for (int p = 0; p < ctx->n_pipelines; p++) {
                        if (ctx->pipelines[p].start_addr == calls[match_idx[0]].addr) {
                            dup = true; break;
                        }
                    }
                    if (dup) continue;

                    snprintf(cp->name, sizeof(cp->name), "%s", pat->name);
                    snprintf(cp->caller, sizeof(cp->caller), "%s", callers[ci]);
                    cp->start_addr = calls[match_idx[0]].addr;
                    cp->end_addr = calls[match_idx[pat->n_steps-1]].addr;
                    cp->n_steps = pat->n_steps;

                    for (int s = 0; s < pat->n_steps; s++) {
                        cp->steps[s].addr = calls[match_idx[s]].addr;
                        snprintf(cp->steps[s].func, sizeof(cp->steps[s].func),
                                 "%s", calls[match_idx[s]].callee);
                    }

                    ctx->n_pipelines++;
                    break; /* only first match per pattern per caller */
                }
            }
        }
    }

    free(calls);

    if (ctx->n_pipelines > 0)
        add_note(ctx, "Crypto patterns: %d pipelines detected", ctx->n_pipelines);
}
