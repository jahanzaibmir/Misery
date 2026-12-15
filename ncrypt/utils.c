/*Author: Jahanzaib Ashraf Mir
Kashmir
CSE GRAD W/S in Cybersecurity
Malware Researcher | Cybersecurity Engineer | Hacker
Copyright © 2026. All Rights Reserved.

This educational script and software is designed
strictly for academic research and defensive analysis.
No part of this script may be reproduced, published, distributed, modified,
sold, rebranded, or executed on any unauthorized systems, networks, or servers,
by any means or in any form, without prior written permission of the copyright owner.

Unauthorized use, deployment, or duplication is strictly prohibited and may result
in severe legal action under applicable copyright and computer crime statutes.

THIS SOFTWARE IS PROVIDED "AS IS" FOR EDUCATIONAL PURPOSES ONLY.
The author assumes zero liability and no responsibility for any misuse, damage,
data loss, or illegal activity resulting from the execution of this code.
Execution against non-consenting target systems is strictly illegal.*/

#include "../crypto.h"
#include "strenc.h"
#include <string.h>

static const BYTE ue_success[] = { 0xF4, 0x4E, 0xA1, 0x3B, 0xC2, 0x48, 0xB1 };
static const BYTE ue_invparam[] = { 0xEE, 0x55, 0xB4, 0x39, 0xCB, 0x52, 0xA6, 0x78, 0xD7, 0x5A, 0xB0, 0x39, 0xCA, 0x5E, 0xB6, 0x3D, 0xD5 };
static const BYTE ue_memalloc[] = { 0xEA, 0x5E, 0xAF, 0x37, 0xD5, 0x42, 0xE2, 0x39, 0xCB, 0x57, 0xAD, 0x3B, 0x87, 0x5D, 0xA3, 0x31, 0xCB };
static const BYTE ue_cryptinit[] = { 0xE4, 0x49, 0xBB, 0x28, 0xD3, 0x54, 0xE2, 0x31, 0xC9, 0x52, 0xB6, 0x78, 0xC1, 0x5A, 0xAB, 0x34 };
static const BYTE ue_keygen[] = { 0xEC, 0x5E, 0xBB, 0x78, 0xC0, 0x5E, 0xAC, 0x78, 0xC1, 0x5A, 0xAB, 0x34 };
static const BYTE ue_encfail[] = { 0xE2, 0x55, 0xA1, 0x2A, 0xDE, 0x4B, 0xB6, 0x31, 0xC8, 0x55, 0xE2, 0x3E, 0xC6, 0x52, 0xAE };
static const BYTE ue_decfail[] = { 0xE3, 0x5E, 0xA1, 0x2A, 0xDE, 0x4B, 0xB6, 0x31, 0xC8, 0x55, 0xE2, 0x3E, 0xC6, 0x52, 0xAE };
static const BYTE ue_macverify[] = { 0xEA, 0x7A, 0x81, 0x78, 0xD1, 0x5E, 0xB0, 0x31, 0xC1, 0x42, 0xE2, 0x3E, 0xC6, 0x52, 0xAE };
static const BYTE ue_ivgen[] = { 0xEE, 0x6D, 0xE2, 0x3F, 0xC2, 0x55, 0xA7, 0x2A, 0xC6, 0x4F, 0xAB, 0x37, 0xC9, 0x1B, 0xA4, 0x39, 0xCE, 0x57 };
static const BYTE ue_bufsz[] = { 0xE5, 0x4E, 0xA4, 0x3E, 0xC2, 0x49, 0xE2, 0x2B, 0xCE, 0x41, 0xA7, 0x78, 0xCE, 0x55, 0xB4, 0x39, 0xCB, 0x52, 0xA6 };
static const BYTE ue_notinit[] = { 0xE9, 0x54, 0xB6, 0x78, 0xCE, 0x55, 0xAB, 0x2C, 0xCE, 0x5A, 0xAE, 0x31, 0xDD, 0x5E, 0xA6 };
static const BYTE ue_macmis[] = { 0xEA, 0x7A, 0x81, 0x78, 0xCA, 0x52, 0xB1, 0x35, 0xC6, 0x4F, 0xA1, 0x30 };
static const BYTE ue_hmaccomp[] = { 0xEF, 0x76, 0x83, 0x1B, 0x87, 0x58, 0xAD, 0x35, 0xD7, 0x4E, 0xB6, 0x39, 0xD3, 0x52, 0xAD, 0x36, 0x87, 0x5D, 0xA3, 0x31, 0xCB };
static const BYTE ue_invmac[] = { 0xEE, 0x55, 0xB4, 0x39, 0xCB, 0x52, 0xA6, 0x78, 0xEA, 0x7A, 0x81, 0x78, 0xCB, 0x5E, 0xAC, 0x3F, 0xD3, 0x53 };
static const BYTE ue_ctxlock[] = { 0xE4, 0x54, 0xAC, 0x2C, 0xC2, 0x43, 0xB6, 0x78, 0xCB, 0x54, 0xA1, 0x33, 0xC2, 0x5F };
static const BYTE ue_unknown[] = { 0xF2, 0x55, 0xA9, 0x36, 0xC8, 0x4C, 0xAC };

void bytes_to_hex(const unsigned char *bytes, size_t len, char *out) {
    if (!bytes || !out) return; 
    static const char hexdig[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hexdig[(bytes[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hexdig[bytes[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

int hex_to_bytes(const char *hex, size_t hexLen, unsigned char *out, size_t outLen) {
    if (!hex || !out) return 0;
    if (hexLen % 2 != 0 || hexLen / 2 > outLen) return 0;
    
    for (size_t i = 0; i < hexLen / 2; i++) {
        unsigned char hi = 0, lo = 0;
        char c = hex[i * 2];
        if      (c >= '0' && c <= '9') hi = (unsigned char)(c - '0');
        else if (c >= 'a' && c <= 'f') hi = (unsigned char)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') hi = (unsigned char)(c - 'A' + 10);
        else return 0;
        c = hex[i * 2 + 1];
        if      (c >= '0' && c <= '9') lo = (unsigned char)(c - '0');
        else if (c >= 'a' && c <= 'f') lo = (unsigned char)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') lo = (unsigned char)(c - 'A' + 10);
        else return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(hexLen / 2);
}

const char *GetErrorString(CRYPTO_ERROR error) {
    static const struct { const BYTE *enc; BYTE len; } tbl[] = {
        { ue_success,   sizeof(ue_success)   },
        { ue_invparam,  sizeof(ue_invparam)  },
        { ue_memalloc,  sizeof(ue_memalloc)  },
        { ue_cryptinit, sizeof(ue_cryptinit) },
        { ue_keygen,    sizeof(ue_keygen)    },
        { ue_encfail,   sizeof(ue_encfail)   },
        { ue_decfail,   sizeof(ue_decfail)   },
        { ue_macverify, sizeof(ue_macverify) },
        { ue_ivgen,     sizeof(ue_ivgen)     },
        { ue_bufsz,     sizeof(ue_bufsz)     },
        { ue_notinit,   sizeof(ue_notinit)   },
        { ue_macmis,    sizeof(ue_macmis)    },
        { ue_hmaccomp,  sizeof(ue_hmaccomp)  },
        { ue_invmac,    sizeof(ue_invmac)    },
        { ue_ctxlock,   sizeof(ue_ctxlock)   },
    };
    __declspec(thread) static char buf[24];
    if (error <= CRYPTO_ERR_CONTEXT_LOCKED) {
        SeDec(buf, tbl[error].enc, tbl[error].len);
        return buf;
    }
    SeDec(buf, ue_unknown, sizeof(ue_unknown));
    return buf;
}
