/*
 * asn1parse.c — Phase 9: ASN.1 / DER deep parser
 *
 * Takes the DER blobs found by rodata.c and recursively walks them,
 * identifying OIDs (with name lookup), integers (iteration counts,
 * key sizes), octet strings (salts, IVs), and nested structures.
 */
#include "rekit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── Known OID database ─────────────────────────────────────────────── */

typedef struct { const uint8_t *oid; size_t len; const char *name; } OidEntry;

static const uint8_t oid_rsa_enc[]   = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01};
static const uint8_t oid_rsa_sha256[]= {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B};
static const uint8_t oid_rsa_sha1[]  = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x05};
static const uint8_t oid_ec_pubkey[] = {0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01};
static const uint8_t oid_ecdsa_sha256[]={0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02};
static const uint8_t oid_aes128cbc[] = {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x02};
static const uint8_t oid_aes256cbc[] = {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x2A};
static const uint8_t oid_aes256gcm[] = {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x2E};
static const uint8_t oid_des3cbc[]   = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x03,0x07};
static const uint8_t oid_pbkdf2[]    = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0C};
static const uint8_t oid_pbes2[]     = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0D};
static const uint8_t oid_hmac_sha1[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x02,0x07};
static const uint8_t oid_hmac_sha256[]={0x2A,0x86,0x48,0x86,0xF7,0x0D,0x02,0x09};
static const uint8_t oid_sha1[]      = {0x2B,0x0E,0x03,0x02,0x1A};
static const uint8_t oid_sha256[]    = {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01};
static const uint8_t oid_p256[]      = {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07};
static const uint8_t oid_p384[]      = {0x2B,0x81,0x04,0x00,0x22};
static const uint8_t oid_p521[]      = {0x2B,0x81,0x04,0x00,0x23};
/* X.509 subject fields */
static const uint8_t oid_cn[]        = {0x55,0x04,0x03};
static const uint8_t oid_org[]       = {0x55,0x04,0x0A};
static const uint8_t oid_country[]   = {0x55,0x04,0x06};

#define OID(arr, name) { arr, sizeof(arr), name }
static const OidEntry known_oids[] = {
    OID(oid_rsa_enc,     "rsaEncryption"),
    OID(oid_rsa_sha256,  "sha256WithRSAEncryption"),
    OID(oid_rsa_sha1,    "sha1WithRSAEncryption"),
    OID(oid_ec_pubkey,   "ecPublicKey"),
    OID(oid_ecdsa_sha256,"ecdsa-with-SHA256"),
    OID(oid_aes128cbc,   "aes-128-cbc"),
    OID(oid_aes256cbc,   "aes-256-cbc"),
    OID(oid_aes256gcm,   "aes-256-gcm"),
    OID(oid_des3cbc,     "des-ede3-cbc"),
    OID(oid_pbkdf2,      "PBKDF2"),
    OID(oid_pbes2,       "PBES2"),
    OID(oid_hmac_sha1,   "HMAC-SHA1"),
    OID(oid_hmac_sha256, "HMAC-SHA256"),
    OID(oid_sha1,        "SHA-1"),
    OID(oid_sha256,      "SHA-256"),
    OID(oid_p256,        "secp256r1 / P-256"),
    OID(oid_p384,        "secp384r1 / P-384"),
    OID(oid_p521,        "secp521r1 / P-521"),
    OID(oid_cn,          "commonName"),
    OID(oid_org,         "organizationName"),
    OID(oid_country,     "countryName"),
};
#define N_OIDS (sizeof(known_oids)/sizeof(known_oids[0]))

static const char *lookup_oid(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < N_OIDS; i++) {
        if (len == known_oids[i].len && memcmp(data, known_oids[i].oid, len) == 0)
            return known_oids[i].name;
    }
    return NULL;
}

/* ── ASN.1 tag names ────────────────────────────────────────────────── */

static const char *tag_name(uint8_t tag) {
    switch (tag & 0x1F) {
        case 0x01: return "BOOLEAN";
        case 0x02: return "INTEGER";
        case 0x03: return "BIT STRING";
        case 0x04: return "OCTET STRING";
        case 0x05: return "NULL";
        case 0x06: return "OID";
        case 0x0C: return "UTF8String";
        case 0x13: return "PrintableStr";
        case 0x16: return "IA5String";
        case 0x17: return "UTCTime";
        case 0x18: return "GenTime";
    }
    if (tag == 0x30) return "SEQUENCE";
    if (tag == 0x31) return "SET";
    if (tag & 0x80) return "CONTEXT";
    return "UNKNOWN";
}

/* ── Recursive DER walker ───────────────────────────────────────────── */

static void walk_der(RekitCtx *ctx, const uint8_t *data, size_t len,
                     uint64_t blob_offset, size_t base_off, int depth) {
    size_t pos = 0;

    while (pos < len && ctx->n_asn1_nodes < MAX_ASN1_NODES) {
        if (pos + 2 > len) break;

        uint8_t tag = data[pos];
        if (tag == 0) { pos++; continue; } /* skip padding */

        /* Parse length */
        size_t hdr_len, val_len;
        if (data[pos+1] < 0x80) {
            val_len = data[pos+1];
            hdr_len = 2;
        } else if (data[pos+1] == 0x81 && pos + 3 <= len) {
            val_len = data[pos+2];
            hdr_len = 3;
        } else if (data[pos+1] == 0x82 && pos + 4 <= len) {
            val_len = ((size_t)data[pos+2] << 8) | data[pos+3];
            hdr_len = 4;
        } else if (data[pos+1] == 0x83 && pos + 5 <= len) {
            val_len = ((size_t)data[pos+2] << 16) | ((size_t)data[pos+3] << 8) | data[pos+4];
            hdr_len = 5;
        } else {
            break; /* can't parse */
        }

        if (pos + hdr_len + val_len > len) break;

        const uint8_t *value = data + pos + hdr_len;

        /* Record node */
        Asn1Node *node = &ctx->asn1_nodes[ctx->n_asn1_nodes++];
        node->blob_offset = blob_offset;
        node->depth = depth;
        node->tag = tag;
        snprintf(node->tag_name, sizeof(node->tag_name), "%s", tag_name(tag));
        node->header_len = hdr_len;
        node->value_len = val_len;
        node->offset_in_blob = base_off + pos;
        node->value_summary[0] = '\0';

        /* Extract value summaries */
        switch (tag) {
        case 0x06: { /* OID */
            const char *name = lookup_oid(value, val_len);
            if (name)
                snprintf(node->value_summary, sizeof(node->value_summary), "%s", name);
            else {
                /* Print raw OID bytes */
                char hex[128] = {0};
                for (size_t j = 0; j < val_len && j < 20; j++)
                    sprintf(hex + j*3, "%02x ", value[j]);
                snprintf(node->value_summary, sizeof(node->value_summary), "OID %s", hex);
            }
            break;
        }
        case 0x02: { /* INTEGER */
            if (val_len <= 4) {
                uint64_t v = 0;
                for (size_t j = 0; j < val_len; j++)
                    v = (v << 8) | value[j];
                snprintf(node->value_summary, sizeof(node->value_summary),
                         "%lu (0x%lx)", (unsigned long)v, (unsigned long)v);
            } else if (val_len <= 8) {
                uint64_t v = 0;
                for (size_t j = 0; j < val_len; j++)
                    v = (v << 8) | value[j];
                snprintf(node->value_summary, sizeof(node->value_summary),
                         "%lu (%zu bytes)", (unsigned long)v, val_len);
            } else {
                snprintf(node->value_summary, sizeof(node->value_summary),
                         "%zu bytes (%zu bits)", val_len, val_len * 8);
            }
            break;
        }
        case 0x04: { /* OCTET STRING */
            if (val_len <= 32) {
                char hex[96] = {0};
                for (size_t j = 0; j < val_len && j < 16; j++)
                    sprintf(hex + j*2, "%02x", value[j]);
                snprintf(node->value_summary, sizeof(node->value_summary),
                         "%zu bytes: %s%s", val_len, hex, val_len > 16 ? "..." : "");
            } else {
                snprintf(node->value_summary, sizeof(node->value_summary),
                         "%zu bytes", val_len);
            }
            break;
        }
        case 0x03: { /* BIT STRING */
            snprintf(node->value_summary, sizeof(node->value_summary),
                     "%zu bytes (%zu bits)", val_len, (val_len - 1) * 8);
            break;
        }
        case 0x13: case 0x0C: case 0x16: { /* String types */
            size_t slen = val_len < 60 ? val_len : 60;
            char tmp[64];
            memcpy(tmp, value, slen);
            tmp[slen] = '\0';
            snprintf(node->value_summary, sizeof(node->value_summary),
                     "\"%s\"%s", tmp, val_len > 60 ? "..." : "");
            break;
        }
        case 0x17: case 0x18: { /* Time */
            size_t slen = val_len < 30 ? val_len : 30;
            char tmp[32];
            memcpy(tmp, value, slen);
            tmp[slen] = '\0';
            snprintf(node->value_summary, sizeof(node->value_summary), "%s", tmp);
            break;
        }
        case 0x05: /* NULL */
            snprintf(node->value_summary, sizeof(node->value_summary), "(null)");
            break;
        }

        /* Recurse into constructed types */
        if ((tag & 0x20) || tag == 0x30 || tag == 0x31 || (tag & 0xA0) == 0xA0) {
            walk_der(ctx, value, val_len, blob_offset, base_off + pos + hdr_len, depth + 1);
        }

        pos += hdr_len + val_len;
    }
}

/* ── Main entry ─────────────────────────────────────────────────────── */

void asn1_deep_parse(RekitCtx *ctx) {
    if (ctx->n_blobs == 0) return;

    ctx->asn1_nodes = calloc(MAX_ASN1_NODES, sizeof(Asn1Node));
    if (!ctx->asn1_nodes) return;

    for (int i = 0; i < ctx->n_blobs; i++) {
        /* Only parse actual DER blobs (not hex or base64) */
        if (strncmp(ctx->blobs[i].type, "asn1", 4) != 0 &&
            strncmp(ctx->blobs[i].type, "rsa_", 4) != 0 &&
            strncmp(ctx->blobs[i].type, "ec_", 3) != 0 &&
            strncmp(ctx->blobs[i].type, "pkcs", 4) != 0 &&
            strncmp(ctx->blobs[i].type, "x509", 4) != 0 &&
            strncmp(ctx->blobs[i].type, "pbkdf", 5) != 0)
            continue;

        /* Find the blob data in the file */
        uint64_t vaddr = ctx->blobs[i].offset;
        for (int s = 0; s < ctx->n_sections; s++) {
            SectionInfo *sec = &ctx->sections[s];
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                uint64_t foff = sec->offset + (vaddr - sec->vaddr);
                if (foff + ctx->blobs[i].size <= ctx->data_len) {
                    walk_der(ctx, ctx->data + foff, ctx->blobs[i].size,
                             vaddr, 0, 0);
                }
                break;
            }
        }
    }

    if (ctx->n_asn1_nodes > 0)
        add_note(ctx, "ASN.1: %d nodes parsed from %d DER blobs", ctx->n_asn1_nodes, ctx->n_blobs);
}
