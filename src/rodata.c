/*
 * rodata.c — Phase 5: Active .rodata extraction
 *
 * Scans data sections for structured blobs: hex-encoded ciphertext,
 * ASN.1/DER structures, base64-encoded data, embedded keys, and
 * certificates. Attempts to parse and classify what it finds.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ── ASN.1 tag identification ───────────────────────────────────────── */

static const char *asn1_tag_name(uint8_t tag) {
    switch (tag) {
        case 0x01: return "BOOLEAN";
        case 0x02: return "INTEGER";
        case 0x03: return "BIT STRING";
        case 0x04: return "OCTET STRING";
        case 0x05: return "NULL";
        case 0x06: return "OID";
        case 0x0C: return "UTF8String";
        case 0x13: return "PrintableString";
        case 0x16: return "IA5String";
        case 0x17: return "UTCTime";
        case 0x18: return "GeneralizedTime";
        case 0x30: return "SEQUENCE";
        case 0x31: return "SET";
        default:
            if (tag & 0x80) return "CONTEXT";
            return NULL;
    }
}

/* Try to parse ASN.1 length at offset, return total structure size or 0 */
static size_t asn1_structure_size(const uint8_t *data, size_t max_len) {
    if (max_len < 2) return 0;

    uint8_t tag = data[0];
    if (!asn1_tag_name(tag) && !(tag & 0x20)) return 0; /* constructed bit */

    size_t len;
    size_t hdr_size;

    if (data[1] < 0x80) {
        len = data[1];
        hdr_size = 2;
    } else if (data[1] == 0x81 && max_len >= 3) {
        len = data[2];
        hdr_size = 3;
    } else if (data[1] == 0x82 && max_len >= 4) {
        len = ((size_t)data[2] << 8) | data[3];
        hdr_size = 4;
    } else if (data[1] == 0x83 && max_len >= 5) {
        len = ((size_t)data[2] << 16) | ((size_t)data[3] << 8) | data[4];
        hdr_size = 5;
    } else {
        return 0;
    }

    size_t total = hdr_size + len;
    if (total > max_len || total > 65536) return 0;
    if (total < 4) return 0; /* too small to be interesting */

    return total;
}

/* ── Hex blob detection ─────────────────────────────────────────────── */

static bool is_hex_char(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* ── Base64 detection ───────────────────────────────────────────────── */

static bool is_b64_char(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
}

/* ── Scan a section for blobs ───────────────────────────────────────── */

static void scan_section_blobs(RekitCtx *ctx, uint64_t sec_offset, uint64_t sec_vaddr, size_t sec_size) {
    if (sec_offset + sec_size > ctx->data_len) return;
    const uint8_t *base = ctx->data + sec_offset;

    /* Scan for ASN.1 SEQUENCE structures (certificates, keys, PKCS) */
    for (size_t i = 0; i + 4 < sec_size; i++) {
        if (ctx->n_blobs >= MAX_BLOBS) return;

        /* ASN.1 SEQUENCE */
        if (base[i] == 0x30 && (base[i+1] >= 0x80)) {
            size_t total = asn1_structure_size(base + i, sec_size - i);
            if (total >= 32) { /* meaningful size */
                /* Try to identify what it is */
                const char *type = "asn1_sequence";
                char detail[256] = {0};

                /* Check for certificate OID (2.5.4.*) */
                if (memmem(base+i, total, "\x06\x03\x55\x04", 4))
                    type = "x509_cert_or_name";

                /* Check for RSA OID */
                static const uint8_t rsa_oid[] = {0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01};
                if (memmem(base+i, total, rsa_oid, sizeof(rsa_oid)))
                    type = "rsa_key_structure";

                /* Check for EC OID */
                static const uint8_t ec_oid[] = {0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D};
                if (memmem(base+i, total, ec_oid, sizeof(ec_oid)))
                    type = "ec_key_structure";

                /* Check for PKCS#8 encrypted */
                static const uint8_t pbes2[] = {0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0D};
                if (memmem(base+i, total, pbes2, sizeof(pbes2)))
                    type = "pkcs8_encrypted";

                /* Check for PBKDF2 */
                static const uint8_t pbkdf2[] = {0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0C};
                if (memmem(base+i, total, pbkdf2, sizeof(pbkdf2)))
                    type = "pbkdf2_params";

                snprintf(detail, sizeof(detail), "DER %zu bytes, tag=0x%02x", total, base[i]);

                /* Try to extract nested info */
                if (strcmp(type, "pkcs8_encrypted") == 0 || strcmp(type, "pbkdf2_params") == 0) {
                    /* Look for iteration count (INTEGER after PBKDF2 OID + salt) */
                    const uint8_t *pbk = memmem(base+i, total, pbkdf2, sizeof(pbkdf2));
                    if (pbk) {
                        /* Walk past OID to find the SEQUENCE with salt + iterations */
                        size_t off = (pbk - (base+i)) + sizeof(pbkdf2);
                        /* Simplified: scan for small INTEGER (iteration count) */
                        for (size_t j = off; j + 4 < total; j++) {
                            if (base[i+j] == 0x02 && base[i+j+1] <= 4 && base[i+j+1] >= 1) {
                                uint32_t val = 0;
                                for (int k = 0; k < base[i+j+1]; k++)
                                    val = (val << 8) | base[i+j+2+k];
                                if (val >= 1000 && val <= 10000000) {
                                    snprintf(detail, sizeof(detail),
                                             "PKCS#8+PBKDF2, iter=%u, struct %zu bytes", val, total);
                                    break;
                                }
                            }
                        }
                    }
                }

                typeof(ctx->blobs[0]) *b = &ctx->blobs[ctx->n_blobs++];
                b->offset = sec_vaddr + i;
                b->size = total;
                snprintf(b->type, sizeof(b->type), "%s", type);
                snprintf(b->detail, sizeof(b->detail), "%s", detail);
                b->entropy = calc_entropy(base+i, total);

                i += total - 1; /* skip past this structure */
                continue;
            }
        }

        /* Hex-encoded blobs (null-terminated strings of hex chars, >= 64 chars = 32 bytes) */
        if (is_hex_char(base[i]) && i > 0 && (base[i-1] == 0 || i == 0)) {
            size_t hex_len = 0;
            while (i + hex_len < sec_size && is_hex_char(base[i+hex_len]))
                hex_len++;
            /* Must be null-terminated and even length */
            if (hex_len >= 64 && (hex_len % 2 == 0) &&
                (i + hex_len >= sec_size || base[i+hex_len] == 0)) {
                if (ctx->n_blobs >= MAX_BLOBS) return;
                typeof(ctx->blobs[0]) *b = &ctx->blobs[ctx->n_blobs++];
                b->offset = sec_vaddr + i;
                b->size = hex_len;
                snprintf(b->type, sizeof(b->type), "hex_blob");
                snprintf(b->detail, sizeof(b->detail),
                         "%zu hex chars = %zu bytes decoded, first 16: %.32s",
                         hex_len, hex_len/2, base+i);
                b->entropy = calc_entropy(base+i, hex_len);

                i += hex_len;
                continue;
            }
        }

        /* Base64 blobs (null-terminated, >= 44 chars = 32 bytes decoded) */
        if (is_b64_char(base[i]) && i > 0 && (base[i-1] == 0 || i == 0) &&
            (base[i] >= 'A' && base[i] <= 'Z')) { /* must start with uppercase */
            size_t b64_len = 0;
            while (i + b64_len < sec_size && is_b64_char(base[i+b64_len]))
                b64_len++;
            if (b64_len >= 44 && (i + b64_len >= sec_size || base[i+b64_len] == 0)) {
                /* Check it's valid base64: length divisible by 4, = only at end */
                bool valid = (b64_len % 4 == 0);
                if (valid) {
                    if (ctx->n_blobs >= MAX_BLOBS) return;
                    typeof(ctx->blobs[0]) *b = &ctx->blobs[ctx->n_blobs++];
                    b->offset = sec_vaddr + i;
                    b->size = b64_len;
                    snprintf(b->type, sizeof(b->type), "base64_blob");
                    size_t decoded_est = (b64_len * 3) / 4;
                    snprintf(b->detail, sizeof(b->detail),
                             "%zu chars, ~%zu bytes decoded, starts: %.40s",
                             b64_len, decoded_est, base+i);
                    b->entropy = calc_entropy(base+i, b64_len);

                    i += b64_len;
                    continue;
                }
            }
        }
    }
}

/* ── Main entry ─────────────────────────────────────────────────────── */

void rodata_extract(RekitCtx *ctx) {
    /* Scan all PROGBITS sections (especially .rodata, .data) */
    for (int i = 0; i < ctx->n_sections; i++) {
        SectionInfo *s = &ctx->sections[i];
        if (s->size == 0) continue;
        if (s->offset + s->size > ctx->data_len) continue;

        /* Only scan data-bearing sections */
        bool is_data = (strcmp(s->name, ".rodata") == 0 ||
                        strcmp(s->name, ".data") == 0 ||
                        strcmp(s->name, ".data.rel.ro") == 0);
        if (!is_data) continue;

        scan_section_blobs(ctx, s->offset, s->vaddr, s->size);
    }

    if (ctx->n_blobs > 0)
        add_note(ctx, "Rodata extraction: %d structured blobs found", ctx->n_blobs);
}
