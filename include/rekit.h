/*
 * rekit.h — Core types and structures for the RE toolkit
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ── Limits ─────────────────────────────────────────────────────────── */
#define MAX_SECTIONS     128
#define MAX_SEGMENTS     32
#define MAX_SYMBOLS      65536
#define MAX_CRYPTO_HITS  512
#define MAX_STRINGS      4096
#define MAX_XREFS        4096
#define MAX_STUBS        1024
#define MAX_FUNCTIONS    2048
#define MAX_LIBRARIES    32

/* ── Architecture ───────────────────────────────────────────────────── */
typedef enum {
    ARCH_UNKNOWN = 0,
    ARCH_ARM64,
    ARCH_ARM32,
    ARCH_X86_64,
    ARCH_X86,
} Arch;

typedef enum {
    FMT_UNKNOWN = 0,
    FMT_ELF,
    FMT_PE,
    FMT_MACHO,
    FMT_DEX,
} BinFormat;

/* ── Section info ───────────────────────────────────────────────────── */
typedef struct {
    char     name[64];
    uint32_t type;
    uint64_t vaddr;
    uint64_t offset;
    uint64_t size;
    uint32_t flags;
    double   entropy;
    bool     executable;
    bool     writable;
} SectionInfo;

/* ── Segment info ───────────────────────────────────────────────────── */
typedef struct {
    uint32_t type;
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
} SegmentInfo;

/* ── Symbol ─────────────────────────────────────────────────────────── */
typedef struct {
    char     name[256];
    uint64_t value;
    uint64_t size;
    uint8_t  type;      /* STT_FUNC, STT_OBJECT, etc */
    uint8_t  bind;      /* STB_GLOBAL, STB_LOCAL, etc */
    bool     is_import; /* value == 0 and imported */
    bool     is_export;
    bool     is_jni;    /* starts with Java_ */
} SymbolInfo;

/* ── Crypto finding ─────────────────────────────────────────────────── */
typedef struct {
    char     name[64];
    char     description[128];
    uint64_t offset;
    int      count; /* number of occurrences (we store only first) */
} CryptoHit;

/* ── Interesting string ─────────────────────────────────────────────── */
typedef struct {
    uint64_t offset;
    char     value[512];
    char     category[32]; /* URL, IP, PEM, HexKey, JavaClass, etc */
} StringHit;

/* ── Cross-reference ────────────────────────────────────────────────── */
typedef struct {
    uint64_t from_addr;  /* instruction that references */
    uint64_t to_addr;    /* target address */
    char     from_func[256];
    char     to_func[256];
    char     type[16];   /* CALL, BRANCH, DATA */
} XrefInfo;

/* ── Discovered function ────────────────────────────────────────────── */
typedef struct {
    char     name[256];
    uint64_t addr;
    uint64_t size;       /* estimated, may be 0 */
    int      n_calls;    /* number of calls to this function found */
    bool     is_entry;   /* JNI / exported entry point */
} FuncInfo;

/* ── Emulation stub descriptor ──────────────────────────────────────── */
typedef struct {
    char     name[256];
    char     category[32]; /* memory, string, threading, etc */
    bool     critical;     /* needs real implementation vs nop */
} StubInfo;


/* ── Extended data ──────────────────────────────────────────────────── */

/* Data flow: argument trace for call sites */
#define MAX_ARG_TRACES 512
typedef struct {
    uint64_t call_addr;       /* address of the BL instruction */
    char     callee[128];     /* function being called */
    char     caller[128];     /* function containing the call */
    struct {
        int      reg;         /* register number (0=x0, 1=x1, etc) */
        bool     is_rodata;   /* loaded from .rodata / constant pool */
        uint64_t rodata_addr; /* if is_rodata: address of the data */
        uint64_t imm_value;   /* if immediate constant */
        char     summary[128];
    } args[4];                /* first 4 arguments */
    int n_args;
} ArgTrace;

/* Crypto pipeline pattern */
#define MAX_PIPELINES 32
typedef struct {
    char     name[64];        /* e.g. "AES-CBC pipeline", "RSA decrypt chain" */
    uint64_t start_addr;
    uint64_t end_addr;
    char     caller[128];
    struct {
        uint64_t addr;
        char     func[128];
    } steps[16];
    int n_steps;
} CryptoPipeline;

/* ASN.1 parsed node */
#define MAX_ASN1_NODES 256
typedef struct {
    uint64_t blob_offset;     /* offset of parent blob in file */
    int      depth;
    uint8_t  tag;
    char     tag_name[32];
    size_t   header_len;
    size_t   value_len;
    size_t   offset_in_blob;
    char     value_summary[128]; /* OID name, integer value, hex preview, etc */
} Asn1Node;


/* ── Master analysis context ────────────────────────────────────────── */
typedef struct {
    /* Input */
    const char *filepath;
    uint8_t    *data;
    size_t      data_len;
    bool        verbose;

    /* Format detection */
    BinFormat   format;
    Arch        arch;
    int         bits;
    bool        is_little_endian;
    const char *format_str;
    const char *arch_str;
    const char *type_str;

    /* Hashes */
    char        sha256_hex[65];

    /* File-level entropy */
    double      file_entropy;

    /* Sections */
    SectionInfo sections[MAX_SECTIONS];
    int         n_sections;

    /* Segments */
    SegmentInfo segments[MAX_SEGMENTS];
    int         n_segments;

    /* Symbols */
    SymbolInfo *symbols;    /* heap allocated */
    int         n_symbols;
    int         n_imports;
    int         n_exports;
    int         n_jni;
    int         n_internal_relocs;
    int         n_external_relocs;
    int         n_total_relocs;

    /* Libraries */
    char        libraries[MAX_LIBRARIES][64];
    int         n_libraries;

    /* Crypto */
    CryptoHit   crypto[MAX_CRYPTO_HITS];
    int         n_crypto;

    /* Strings */
    StringHit   strings[MAX_STRINGS];
    int         n_strings;
    int         n_total_strings;

    /* Disassembly - cross-references */
    XrefInfo    xrefs[MAX_XREFS];
    int         n_xrefs;

    /* Discovered functions */
    FuncInfo    functions[MAX_FUNCTIONS];
    int         n_functions;

    /* Emulation stubs */
    StubInfo    stubs[MAX_STUBS];
    int         n_stubs;

    /* Warnings / notes */
    char        notes[32][256];
    int         n_notes;

    /* ELF-specific: dynstr location for lookups */
    const char *dynstr;
    size_t      dynstr_size;

    /* ── Rodata blobs (Phase 5) ─────────────────────────────────────── */
    #define MAX_BLOBS 128
    struct {
        uint64_t offset;
        size_t   size;
        char     type[32];       /* hex_key, asn1, base64, cert, etc */
        char     detail[256];
        double   entropy;
    } blobs[MAX_BLOBS];
    int n_blobs;

    /* ── Data flow traces (Phase 8) ─────────────────────────────────── */
    ArgTrace   *arg_traces;  /* heap allocated */
    int         n_arg_traces;

    /* ── Crypto pipelines (Phase 10) ────────────────────────────────── */
    CryptoPipeline pipelines[MAX_PIPELINES];
    int         n_pipelines;

    /* ── ASN.1 parsed nodes (Phase 9) ───────────────────────────────── */
    Asn1Node   *asn1_nodes;  /* heap allocated */
    int         n_asn1_nodes;

} RekitCtx;

/* ── Module interfaces ──────────────────────────────────────────────── */

/* Phase 1: Recon */
void recon_detect_format(RekitCtx *ctx);
void recon_compute_hashes(RekitCtx *ctx);
void recon_parse_elf(RekitCtx *ctx);
void recon_scan_crypto(RekitCtx *ctx);
void recon_extract_strings(RekitCtx *ctx);

/* Phase 2: Disassembly */
void disasm_analyze(RekitCtx *ctx);

/* Phase 3: Emulation prep */
void emu_prepare(RekitCtx *ctx);

/* Phase 4: Report */
void report_print(RekitCtx *ctx);

/* Phase 5: Rodata extraction — find and classify data blobs */
void rodata_extract(RekitCtx *ctx);

/* Phase 6: Harness generation — emit C skeleton for Unicorn emulation */
void harness_generate(RekitCtx *ctx, const char *output_dir);

/* Phase 7: Interactive disassembly — disassemble a single function */
void idisasm_function(RekitCtx *ctx, uint64_t addr, int max_insns);

/* Phase 8: Data flow — backward slice from call sites to find .rodata refs */
void dataflow_analyze(RekitCtx *ctx);

/* Phase 9: ASN.1 deep parse — walk DER blobs and extract structured fields */
void asn1_deep_parse(RekitCtx *ctx);

/* Phase 10: Crypto pattern detection — identify pipelines from call sequences */
void crypto_patterns_detect(RekitCtx *ctx);

/* Phase 11: Binary diff */
void bindiff_run(RekitCtx *ctx, RekitCtx *ctx_old);

/* Phase 12: Export — JSON, Markdown, Ghidra script */
void export_json(RekitCtx *ctx, const char *path);
void export_markdown(RekitCtx *ctx, const char *path);
void export_ghidra(RekitCtx *ctx, const char *path);
/* ── Utility ────────────────────────────────────────────────────────── */
double calc_entropy(const uint8_t *data, size_t len);
const char *entropy_class_str(double e);
void add_note(RekitCtx *ctx, const char *fmt, ...);
