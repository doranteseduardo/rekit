/*
 * recon.c — Phase 1: Binary reconnaissance
 *
 * Format detection, ELF64 parsing (sections, segments, symbols,
 * relocations, libraries), crypto constant scanning, string extraction.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ── Inline ELF64 structures (no elf.h dependency) ──────────────────── */

#define EI_NIDENT 16
#define ELFCLASS64 2
#define ELFDATA2LSB 1

#define ET_REL 1
#define ET_EXEC 2
#define ET_DYN 3

#define EM_386 3
#define EM_ARM 40
#define EM_X86_64 62
#define EM_AARCH64 183

#define SHT_NULL 0
#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define SHT_DYNAMIC 6
#define SHT_NOTE 7
#define SHT_NOBITS 8
#define SHT_DYNSYM 11

#define PT_LOAD 1
#define PT_DYNAMIC 2

#define DT_NULL 0
#define DT_NEEDED 1

#define PF_X 1
#define PF_W 2
#define PF_R 4

#define STB_LOCAL 0
#define STT_FUNC 2

#define ELF64_ST_BIND(i) ((i)>>4)
#define ELF64_ST_TYPE(i) ((i)&0xf)
#define ELF64_R_SYM(i)   ((i)>>32)

typedef struct {
    uint8_t e_ident[EI_NIDENT]; uint16_t e_type, e_machine;
    uint32_t e_version; uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags; uint16_t e_ehsize, e_phentsize, e_phnum;
    uint16_t e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t sh_name, sh_type; uint64_t sh_flags, sh_addr, sh_offset, sh_size;
    uint32_t sh_link, sh_info; uint64_t sh_addralign, sh_entsize;
} Elf64_Shdr;

typedef struct {
    uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr;
    uint64_t p_filesz, p_memsz, p_align;
} Elf64_Phdr;

typedef struct {
    uint32_t st_name; uint8_t st_info, st_other; uint16_t st_shndx;
    uint64_t st_value, st_size;
} Elf64_Sym;

typedef struct {
    uint64_t r_offset, r_info; int64_t r_addend;
} Elf64_Rela;

typedef struct {
    int64_t d_tag; uint64_t d_val;
} Elf64_Dyn;


/* ── Format detection ───────────────────────────────────────────────── */

void recon_detect_format(RekitCtx *ctx) {
    const uint8_t *d = ctx->data;
    size_t len = ctx->data_len;

    ctx->format = FMT_UNKNOWN;
    ctx->arch = ARCH_UNKNOWN;
    ctx->bits = 0;
    ctx->format_str = "Unknown";
    ctx->arch_str = "unknown";
    ctx->type_str = "raw binary";
    ctx->is_little_endian = true;

    if (len < 16) return;

    if (d[0]==0x7f && d[1]=='E' && d[2]=='L' && d[3]=='F') {
        ctx->format = FMT_ELF;
        ctx->format_str = "ELF";
        ctx->bits = (d[4] == ELFCLASS64) ? 64 : 32;
        ctx->is_little_endian = (d[5] == ELFDATA2LSB);

        if (ctx->bits == 64 && len >= sizeof(Elf64_Ehdr)) {
            const Elf64_Ehdr *eh = (const Elf64_Ehdr *)d;
            switch (eh->e_machine) {
                case EM_AARCH64: ctx->arch = ARCH_ARM64; ctx->arch_str = "ARM64/AArch64"; break;
                case EM_X86_64:  ctx->arch = ARCH_X86_64; ctx->arch_str = "x86_64"; break;
                case EM_386:     ctx->arch = ARCH_X86; ctx->arch_str = "x86"; break;
                case EM_ARM:     ctx->arch = ARCH_ARM32; ctx->arch_str = "ARM32"; break;
                default:         ctx->arch_str = "unknown"; break;
            }
            switch (eh->e_type) {
                case ET_REL:  ctx->type_str = "REL (relocatable)"; break;
                case ET_EXEC: ctx->type_str = "EXEC (executable)"; break;
                case ET_DYN:  ctx->type_str = "DYN (shared lib)"; break;
                default:      ctx->type_str = "unknown"; break;
            }
        }
    } else if (d[0]=='M' && d[1]=='Z') {
        ctx->format = FMT_PE;
        ctx->format_str = "PE";
        ctx->arch_str = "x86/x64";
        ctx->type_str = "PE executable";
    } else if ((d[0]==0xFE&&d[1]==0xED&&d[2]==0xFA) ||
               (d[3]==0xFE&&d[2]==0xED&&d[1]==0xFA)) {
        ctx->format = FMT_MACHO;
        ctx->format_str = "Mach-O";
    } else if (d[0]=='d' && d[1]=='e' && d[2]=='x') {
        ctx->format = FMT_DEX;
        ctx->format_str = "DEX";
        ctx->arch_str = "Dalvik";
    }
}

/* ── ELF parsing ────────────────────────────────────────────────────── */


void recon_parse_elf(RekitCtx *ctx) {
    if (ctx->format != FMT_ELF || ctx->bits != 64) return;

    const uint8_t *d = ctx->data;
    size_t len = ctx->data_len;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)d;

    /* Section headers */
    const Elf64_Shdr *shdrs = NULL;
    const char *shstrtab = NULL;

    if (eh->e_shoff && eh->e_shoff + eh->e_shnum * sizeof(Elf64_Shdr) <= len) {
        shdrs = (const Elf64_Shdr *)(d + eh->e_shoff);
        if (eh->e_shstrndx < eh->e_shnum) {
            const Elf64_Shdr *ss = &shdrs[eh->e_shstrndx];
            if (ss->sh_offset + ss->sh_size <= len)
                shstrtab = (const char *)(d + ss->sh_offset);
        }
    }

    if (!shdrs) return;

    /* Parse sections */
    for (int i = 0; i < eh->e_shnum && ctx->n_sections < MAX_SECTIONS; i++) {
        const Elf64_Shdr *sh = &shdrs[i];
        SectionInfo *si = &ctx->sections[ctx->n_sections++];
        memset(si, 0, sizeof(*si));

        if (shstrtab && sh->sh_name < shdrs[eh->e_shstrndx].sh_size)
            snprintf(si->name, sizeof(si->name), "%s", shstrtab + sh->sh_name);
        else
            snprintf(si->name, sizeof(si->name), "(idx %d)", i);

        si->type = sh->sh_type;
        si->vaddr = sh->sh_addr;
        si->offset = sh->sh_offset;
        si->size = sh->sh_size;
        si->flags = sh->sh_flags;
        si->executable = !!(sh->sh_flags & 0x4); /* SHF_EXECINSTR */
        si->writable = !!(sh->sh_flags & 0x1);   /* SHF_WRITE */

        if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0 &&
            sh->sh_offset + sh->sh_size <= len)
            si->entropy = calc_entropy(d + sh->sh_offset, sh->sh_size);
    }

    /* Parse segments */
    if (eh->e_phoff && eh->e_phoff + eh->e_phnum * sizeof(Elf64_Phdr) <= len) {
        const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(d + eh->e_phoff);
        for (int i = 0; i < eh->e_phnum && ctx->n_segments < MAX_SEGMENTS; i++) {
            SegmentInfo *sg = &ctx->segments[ctx->n_segments++];
            sg->type = phdrs[i].p_type;
            sg->vaddr = phdrs[i].p_vaddr;
            sg->offset = phdrs[i].p_offset;
            sg->filesz = phdrs[i].p_filesz;
            sg->memsz = phdrs[i].p_memsz;
            sg->flags = phdrs[i].p_flags;
        }
    }

    /* Find .dynstr, .dynsym */
    const char *dynstr = NULL;
    size_t dynstr_size = 0;
    const Elf64_Sym *dynsym = NULL;
    size_t dynsym_count = 0;

    for (int i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *sh = &shdrs[i];
        const char *name = shstrtab ? shstrtab + sh->sh_name : "";

        if (strcmp(name, ".dynstr") == 0 && sh->sh_offset + sh->sh_size <= len) {
            dynstr = (const char *)(d + sh->sh_offset);
            dynstr_size = sh->sh_size;
            ctx->dynstr = dynstr;
            ctx->dynstr_size = dynstr_size;
            if (dynstr_size > 65535)
                add_note(ctx, ".dynstr is %zu bytes (>65535) — watch for st_name offset bugs in custom ELF loaders", dynstr_size);
        }
        if (strcmp(name, ".dynsym") == 0 && sh->sh_offset + sh->sh_size <= len) {
            dynsym = (const Elf64_Sym *)(d + sh->sh_offset);
            dynsym_count = sh->sh_size / sizeof(Elf64_Sym);
        }
    }

    if (!dynsym || !dynstr) return;

    /* Allocate symbols */
    ctx->symbols = calloc(dynsym_count, sizeof(SymbolInfo));
    if (!ctx->symbols) return;

    for (size_t i = 1; i < dynsym_count && ctx->n_symbols < MAX_SYMBOLS; i++) {
        const Elf64_Sym *sym = &dynsym[i];
        if (sym->st_name >= dynstr_size) continue;
        const char *sname = dynstr + sym->st_name;
        if (!sname[0]) continue;

        SymbolInfo *si = &ctx->symbols[ctx->n_symbols++];
        snprintf(si->name, sizeof(si->name), "%s", sname);
        si->value = sym->st_value;
        si->size = sym->st_size;
        si->type = ELF64_ST_TYPE(sym->st_info);
        si->bind = ELF64_ST_BIND(sym->st_info);
        si->is_import = (sym->st_value == 0 && si->type == STT_FUNC);
        si->is_export = (sym->st_value > 0 && si->bind != STB_LOCAL && si->type == STT_FUNC);
        si->is_jni = (strncmp(sname, "Java_", 5) == 0);

        if (si->is_import) ctx->n_imports++;
        if (si->is_export) ctx->n_exports++;
        if (si->is_jni) ctx->n_jni++;
    }

    /* Count relocations */
    for (int i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *sh = &shdrs[i];
        const char *name = shstrtab ? shstrtab + sh->sh_name : "";
        if (sh->sh_type == SHT_RELA) {
            size_t count = sh->sh_size / sizeof(Elf64_Rela);
            ctx->n_total_relocs += count;

            if (strcmp(name, ".rela.plt") == 0 && sh->sh_offset + sh->sh_size <= len) {
                const Elf64_Rela *relas = (const Elf64_Rela *)(d + sh->sh_offset);
                for (size_t j = 0; j < count; j++) {
                    uint64_t sym_idx = ELF64_R_SYM(relas[j].r_info);
                    if (sym_idx < dynsym_count) {
                        if (dynsym[sym_idx].st_value > 0)
                            ctx->n_internal_relocs++;
                        else
                            ctx->n_external_relocs++;
                    }
                }
            }
        }
    }

    /* Libraries (DT_NEEDED) */
    for (int i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_type == SHT_DYNAMIC && sh->sh_offset + sh->sh_size <= len) {
            const Elf64_Dyn *dyn = (const Elf64_Dyn *)(d + sh->sh_offset);
            size_t ndyn = sh->sh_size / sizeof(Elf64_Dyn);
            for (size_t j = 0; j < ndyn && dyn[j].d_tag != DT_NULL; j++) {
                if (dyn[j].d_tag == DT_NEEDED && dyn[j].d_val < dynstr_size &&
                    ctx->n_libraries < MAX_LIBRARIES) {
                    snprintf(ctx->libraries[ctx->n_libraries], 64, "%s",
                             dynstr + dyn[j].d_val);
                    ctx->n_libraries++;
                }
            }
            break;
        }
    }
}


/* ── Crypto constant scanning ───────────────────────────────────────── */

typedef struct { const char *name; const uint8_t *pat; size_t len; const char *desc; } CryptoSig;

static const uint8_t aes_sbox[] = {
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
};
static const uint8_t sha256_k_b[] = {
    0x42,0x8A,0x2F,0x98,0x71,0x37,0x44,0x91,0xB5,0xC0,0xFB,0xCF,0xE9,0xB5,0xDB,0xA5,
    0x39,0x56,0xC2,0x5B,0x59,0xF1,0x11,0xF1,0x92,0x3F,0x82,0xA4,0xAB,0x1C,0x5E,0xD5,
};
static const uint8_t sha256_h0[] = {
    0x6A,0x09,0xE6,0x67,0xBB,0x67,0xAE,0x85,0x3C,0x6E,0xF3,0x72,0xA5,0x4F,0xF5,0x3A,
    0x51,0x0E,0x52,0x7F,0x9B,0x05,0x68,0x8C,0x1F,0x83,0xD9,0xAB,0x5B,0xE0,0xCD,0x19,
};
static const uint8_t md5_sines[] = { 0x78,0xA4,0x6A,0xD7,0x56,0xB7,0xC7,0xE8,0xDB,0x70,0x20,0x24,0xEE,0xCE,0xBD,0xC1 };
static const uint8_t bf_pi[] = { 0x24,0x3F,0x6A,0x88,0x85,0xA3,0x08,0xD3,0x13,0x19,0x8A,0x2E,0x03,0x70,0x73,0x44 };
static const uint8_t oid_rsa[] = { 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01 };
static const uint8_t oid_ec[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D };
static const uint8_t oid_pbkdf2[] = { 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0C };
static const uint8_t oid_pbes2[] = { 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0D };
static const uint8_t oid_3des[] = { 0x06,0x08,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x03,0x07 };

#define STRSIG(n,s,d) { n, (const uint8_t*)s, sizeof(s)-1, d }
#define BINSIG(n,b,d) { n, b, sizeof(b), d }

static const CryptoSig crypto_sigs[] = {
    BINSIG("AES S-Box", aes_sbox, "AES encryption (Rijndael S-Box)"),
    BINSIG("SHA-256 K", sha256_k_b, "SHA-256 hash (round constants)"),
    BINSIG("SHA-256 H0", sha256_h0, "SHA-256 initial hash values"),
    BINSIG("MD5 sine", md5_sines, "MD5 hash (T values)"),
    BINSIG("Blowfish Pi", bf_pi, "Blowfish cipher (Pi init)"),
    BINSIG("RSA OID", oid_rsa, "RSA key (ASN.1)"),
    BINSIG("EC OID", oid_ec, "Elliptic curve (ASN.1)"),
    BINSIG("PBKDF2 OID", oid_pbkdf2, "PBKDF2 key derivation"),
    BINSIG("PBES2 OID", oid_pbes2, "PBES2 password encryption"),
    BINSIG("3DES-CBC OID", oid_3des, "Triple DES CBC"),
    STRSIG("RSA XML", "<RSAPublicKey>", "RSA public key (Chilkat XML)"),
    STRSIG("ECC XML", "<EccPublicKey>", "ECC public key (Chilkat XML)"),
    STRSIG("PEM RSA", "-----BEGIN RSA", "PEM RSA key"),
    STRSIG("PEM cert", "-----BEGIN CERT", "PEM X.509 certificate"),
    STRSIG("PEM privkey", "-----BEGIN PRIV", "PEM private key"),
    STRSIG("CkCrypt2", "CkCrypt2", "Chilkat encryption lib"),
    STRSIG("CkRsa", "CkRsa", "Chilkat RSA lib"),
    STRSIG("CkEcc", "CkEcc", "Chilkat ECC/ECDSA lib"),
    STRSIG("EVP_Encrypt", "EVP_EncryptInit", "OpenSSL EVP"),
    STRSIG("BIO_new", "BIO_new_mem_buf", "OpenSSL BIO"),
};
#define N_SIGS (sizeof(crypto_sigs)/sizeof(crypto_sigs[0]))

void recon_scan_crypto(RekitCtx *ctx) {
    for (size_t s = 0; s < N_SIGS; s++) {
        const CryptoSig *sig = &crypto_sigs[s];
        int count = 0;
        size_t off = 0;
        uint64_t first_offset = 0;

        while (off + sig->len <= ctx->data_len) {
            const uint8_t *found = memmem(ctx->data + off, ctx->data_len - off,
                                          sig->pat, sig->len);
            if (!found) break;
            if (count == 0) first_offset = found - ctx->data;
            count++;
            off = (found - ctx->data) + 1;
        }

        if (count > 0 && ctx->n_crypto < MAX_CRYPTO_HITS) {
            CryptoHit *ch = &ctx->crypto[ctx->n_crypto++];
            snprintf(ch->name, sizeof(ch->name), "%s", sig->name);
            snprintf(ch->description, sizeof(ch->description), "%s", sig->desc);
            ch->offset = first_offset;
            ch->count = count;
        }
    }
}


/* ── String extraction ──────────────────────────────────────────────── */

static bool is_interesting(const char *s, size_t slen) {
    if (strstr(s, "http://") || strstr(s, "https://")) return true;
    if (strncmp(s, "-----BEGIN", 10) == 0) return true;
    if (strstr(s, "<RSA") || strstr(s, "<Ecc") || strstr(s, "<DSA")) return true;
    if (s[0]=='/' && strchr(s+1, '/')) return true;
    if (strncmp(s,"com.",4)==0 || strncmp(s,"org.",4)==0 ||
        strncmp(s,"android.",8)==0 || strncmp(s,"java.",5)==0 ||
        strncmp(s,"Java_",5)==0) return true;
    /* Hex keys */
    if (slen >= 64) {
        int hx = 0;
        for (size_t i = 0; i < slen && isxdigit((unsigned char)s[i]); i++) hx++;
        if (hx >= 64) return true;
    }
    /* IP addresses */
    int dots = 0, digs = 0;
    for (size_t i = 0; i < slen && i < 20; i++) {
        if (s[i]=='.') dots++;
        if (isdigit((unsigned char)s[i])) digs++;
    }
    if (dots == 3 && digs >= 4) return true;
    /* su paths (root detection) */
    if (strstr(s, "/su") || strstr(s, "xbin/su")) return true;
    return false;
}

static const char *categorise(const char *s) {
    if (strstr(s,"http://") || strstr(s,"https://")) return "URL";
    if (strncmp(s,"-----BEGIN",10)==0) return "PEM";
    if (strstr(s,"<RSA") || strstr(s,"<Ecc")) return "CryptoXML";
    if (strncmp(s,"Java_",5)==0) return "JNI";
    if (strncmp(s,"com.",4)==0 || strncmp(s,"android.",8)==0) return "JavaClass";
    if (s[0]=='/' && strchr(s+1,'/')) return "FilePath";
    if (strstr(s,"/su") || strstr(s,"xbin")) return "RootCheck";
    return "Misc";
}

void recon_extract_strings(RekitCtx *ctx) {
    const int MIN_LEN = 6;
    char buf[512];
    size_t bpos = 0;
    size_t start = 0;
    int total = 0;

    for (size_t i = 0; i <= ctx->data_len; i++) {
        uint8_t c = (i < ctx->data_len) ? ctx->data[i] : 0;
        if (c >= 0x20 && c < 0x7F && bpos < sizeof(buf)-1) {
            if (bpos == 0) start = i;
            buf[bpos++] = (char)c;
        } else {
            if ((int)bpos >= MIN_LEN) {
                buf[bpos] = '\0';
                total++;
                if (is_interesting(buf, bpos) && ctx->n_strings < MAX_STRINGS) {
                    StringHit *sh = &ctx->strings[ctx->n_strings++];
                    sh->offset = start;
                    snprintf(sh->value, sizeof(sh->value), "%s", buf);
                    snprintf(sh->category, sizeof(sh->category), "%s", categorise(buf));
                }
            }
            bpos = 0;
        }
    }
    ctx->n_total_strings = total;
}
