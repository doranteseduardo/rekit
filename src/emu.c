/*
 * emu.c — Phase 3: Emulation preparation
 *
 * Analyses the binary to produce everything needed to set up a Unicorn
 * emulation harness: memory layout, stub list categorised by type,
 * entry points, and patch recommendations.
 *
 * Does NOT run emulation — it generates the plan. The output is a
 * ready-to-use C skeleton that the researcher fills in.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── Stub categorisation ────────────────────────────────────────────── */

static const char *categorise_stub(const char *name) {
    /* Memory management */
    if (strncmp(name,"malloc",6)==0 || strncmp(name,"free",4)==0 ||
        strncmp(name,"realloc",7)==0 || strncmp(name,"calloc",6)==0 ||
        strncmp(name,"posix_memalign",14)==0 ||
        strncmp(name,"memcpy",6)==0 || strncmp(name,"memmove",7)==0 ||
        strncmp(name,"memset",6)==0 || strncmp(name,"memcmp",6)==0 ||
        strncmp(name,"memchr",6)==0 ||
        strncmp(name,"_Znw",4)==0 || strncmp(name,"_Zna",4)==0 ||
        strncmp(name,"_Zdl",4)==0 || strncmp(name,"_Zda",4)==0)
        return "memory";

    /* String operations */
    if (strncmp(name,"str",3)==0 || strncmp(name,"tolower",7)==0 ||
        strncmp(name,"toupper",7)==0 || strncmp(name,"isalnum",7)==0 ||
        strncmp(name,"atoi",4)==0 || strncmp(name,"atof",4)==0 ||
        strncmp(name,"snprintf",8)==0 || strncmp(name,"sscanf",6)==0 ||
        strncmp(name,"sprintf",7)==0 || strncmp(name,"vsnprintf",9)==0)
        return "string";

    /* Threading / synchronisation */
    if (strncmp(name,"pthread_",8)==0 || strncmp(name,"sem_",4)==0 ||
        strncmp(name,"__cxa_",6)==0 || strncmp(name,"__register_atfork",17)==0)
        return "threading";

    /* Network */
    if (strncmp(name,"socket",6)==0 || strncmp(name,"connect",7)==0 ||
        strncmp(name,"bind",4)==0 || strncmp(name,"send",4)==0 ||
        strncmp(name,"recv",4)==0 || strncmp(name,"getaddr",7)==0 ||
        strncmp(name,"gethost",7)==0 || strncmp(name,"inet_",5)==0 ||
        strncmp(name,"select",6)==0 || strncmp(name,"poll",4)==0 ||
        strncmp(name,"shutdown",8)==0 || strncmp(name,"setsockopt",10)==0 ||
        strncmp(name,"getsock",7)==0)
        return "network";

    /* File I/O */
    if (strncmp(name,"fopen",5)==0 || strncmp(name,"fclose",6)==0 ||
        strncmp(name,"fread",5)==0 || strncmp(name,"fwrite",6)==0 ||
        strncmp(name,"fseek",5)==0 || strncmp(name,"ftell",5)==0 ||
        strncmp(name,"open",4)==0 || strncmp(name,"close",5)==0 ||
        strncmp(name,"read",4)==0 || strncmp(name,"write",5)==0 ||
        strncmp(name,"stat",4)==0 || strncmp(name,"fstat",5)==0 ||
        strncmp(name,"mkdir",5)==0 || strncmp(name,"remove",6)==0 ||
        strncmp(name,"rename",6)==0)
        return "filesystem";

    /* Crypto libraries */
    if (strncmp(name,"Ck",2)==0 || strncmp(name,"SSL_",4)==0 ||
        strncmp(name,"EVP_",4)==0 || strncmp(name,"RSA_",4)==0 ||
        strncmp(name,"AES_",4)==0 || strncmp(name,"BIO_",4)==0 ||
        strncmp(name,"SHA",3)==0 || strncmp(name,"MD5",3)==0 ||
        strncmp(name,"HMAC",4)==0)
        return "crypto";

    /* Time */
    if (strncmp(name,"time",4)==0 || strncmp(name,"gettimeofday",12)==0 ||
        strncmp(name,"gmtime",6)==0 || strncmp(name,"localtime",9)==0 ||
        strncmp(name,"mktime",6)==0 || strncmp(name,"tzset",5)==0 ||
        strncmp(name,"srand",5)==0 || strncmp(name,"clock",5)==0)
        return "time";

    /* System */
    if (strncmp(name,"__stack_chk",11)==0 || strncmp(name,"__errno",7)==0 ||
        strncmp(name,"abort",5)==0 || strncmp(name,"__assert",8)==0 ||
        strncmp(name,"getenv",6)==0 || strncmp(name,"getpid",6)==0 ||
        strncmp(name,"dlopen",6)==0 || strncmp(name,"dlsym",5)==0 ||
        strncmp(name,"dlclose",7)==0 || strncmp(name,"syscall",7)==0 ||
        strncmp(name,"getauxval",9)==0 || strncmp(name,"__system_",9)==0 ||
        strncmp(name,"android_",8)==0 || strncmp(name,"usleep",6)==0 ||
        strncmp(name,"dl_iterate",10)==0)
        return "system";

    /* Locale / wide char */
    if (strncmp(name,"setlocale",9)==0 || strncmp(name,"newlocale",9)==0 ||
        strncmp(name,"uselocale",9)==0 || strncmp(name,"freelocale",10)==0 ||
        strncmp(name,"wcs",3)==0 || strncmp(name,"wctob",5)==0 ||
        strncmp(name,"btowc",5)==0 || strncmp(name,"mbr",3)==0 ||
        strncmp(name,"mbs",3)==0 || strncmp(name,"wcr",3)==0 ||
        strncmp(name,"mbt",3)==0 || strncmp(name,"wmem",4)==0 ||
        strncmp(name,"swprintf",8)==0 || strncmp(name,"isw",3)==0 ||
        strncmp(name,"tow",3)==0 || strncmp(name,"__ctype",7)==0 ||
        strncmp(name,"localeconv",10)==0)
        return "locale";

    /* I/O */
    if (strncmp(name,"fprintf",7)==0 || strncmp(name,"fputc",5)==0 ||
        strncmp(name,"vfprintf",8)==0 || strncmp(name,"vasprintf",9)==0 ||
        strncmp(name,"syslog",6)==0 || strncmp(name,"openlog",7)==0 ||
        strncmp(name,"closelog",8)==0)
        return "io";

    return "other";
}

static bool is_critical_stub(const char *category, const char *name) {
    /* These need real implementations, not just nop/ret0 */
    if (strcmp(category, "memory") == 0) return true;
    if (strcmp(category, "string") == 0) {
        return (strncmp(name,"strlen",6)==0 || strncmp(name,"strchr",6)==0 ||
                strncmp(name,"strcmp",6)==0 || strncmp(name,"strncmp",7)==0 ||
                strncmp(name,"memcpy",6)==0 || strncmp(name,"memset",6)==0 ||
                strncmp(name,"memcmp",6)==0 || strncmp(name,"memmove",7)==0);
    }
    if (strcmp(category, "crypto") == 0) return true;
    return false;
}

/* ── Main preparation ───────────────────────────────────────────────── */

void emu_prepare(RekitCtx *ctx) {
    if (ctx->format != FMT_ELF) {
        add_note(ctx, "Emulation: only ELF binaries supported for harness generation");
        return;
    }

    /* Build stub list from imports */
    for (int i = 0; i < ctx->n_symbols; i++) {
        if (!ctx->symbols[i].is_import) continue;
        if (ctx->n_stubs >= MAX_STUBS) break;

        StubInfo *st = &ctx->stubs[ctx->n_stubs++];
        snprintf(st->name, sizeof(st->name), "%s", ctx->symbols[i].name);
        const char *cat = categorise_stub(st->name);
        snprintf(st->category, sizeof(st->category), "%s", cat);
        st->critical = is_critical_stub(cat, st->name);
    }

    /* Identify internal functions that might need overrides (anti-tamper, licensing) */
    const char *suspicious[] = {
        "isSafe", "isRoot", "isDebug", "checkRoot", "isEmulator",
        "isUnlocked", "hR", "updateCtr", "getLic", "getRemaining",
        "hasRemaining", "isUnlimited", "isUpToDate", "getValidity",
        "UnlockBundle", "UnlockComponent",
        NULL
    };

    for (int i = 0; i < ctx->n_symbols; i++) {
        if (ctx->symbols[i].is_import) continue;
        if (ctx->symbols[i].value == 0) continue;

        for (const char **p = suspicious; *p; p++) {
            if (strstr(ctx->symbols[i].name, *p)) {
                add_note(ctx, "Potential anti-tamper/licensing: %s at 0x%lx — consider stubbing to bypass",
                         ctx->symbols[i].name, (unsigned long)ctx->symbols[i].value);
                break;
            }
        }
    }

    /* Count total LOAD segment size for memory mapping */
    uint64_t total_load = 0;
    for (int i = 0; i < ctx->n_segments; i++) {
        if (ctx->segments[i].type == 1) /* PT_LOAD */
            total_load += ctx->segments[i].memsz;
    }

    add_note(ctx, "Emulation: %d stubs needed (%d critical), LOAD size %.1f MB",
             ctx->n_stubs,
             (int)({int c=0; for(int i=0;i<ctx->n_stubs;i++) if(ctx->stubs[i].critical) c++; c;}),
             (double)total_load / (1024*1024));
}
