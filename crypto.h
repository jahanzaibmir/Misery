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

#ifndef CRYPTO_H
#define CRYPTO_H

#include <windows.h>
#include <stdbool.h>
#include <stddef.h>

void bytes_to_hex(const unsigned char *bytes, size_t len, char *out);
int  hex_to_bytes(const char *hex, size_t hexLen, unsigned char *out, size_t outLen);

#define AES_KEY_SIZE_256 32
#define SALT_SIZE        16
#define IV_SIZE          16
#define HMAC_SHA256_SIZE 32
#define ENCRYPT_OVERHEAD (SALT_SIZE + IV_SIZE + HMAC_SHA256_SIZE)
#define AES_BLOCK_SIZE   16
#define MAX_BUFFER_SIZE  (100u * 1024u * 1024u)
#define RAW_KEY_SIZE     32

typedef enum {
    CRYPTO_SUCCESS             = 0,
    CRYPTO_ERR_INVALID_PARAM   = 1,
    CRYPTO_ERR_MEMORY_ALLOC    = 2,
    CRYPTO_ERR_CRYPTO_INIT     = 3,
    CRYPTO_ERR_KEY_GEN         = 4,
    CRYPTO_ERR_ENCRYPT         = 5,
    CRYPTO_ERR_DECRYPT         = 6,
    CRYPTO_ERR_MAC_VERIFY      = 7,
    CRYPTO_ERR_IV_GEN          = 8,
    CRYPTO_ERR_BUFFER_SIZE     = 9,
    CRYPTO_ERR_NOT_INITIALIZED = 10,
    CRYPTO_ERR_MAC_MISMATCH    = 11,
    CRYPTO_ERR_HMAC_COMPUTE    = 12,
    CRYPTO_ERR_INVALID_MAC     = 13,
    CRYPTO_ERR_CONTEXT_LOCKED  = 14
} CRYPTO_ERROR;

typedef struct {
    HCRYPTPROV       hProv;
    HCRYPTKEY        hKey;
    HCRYPTKEY        hHmacKey;
    CRITICAL_SECTION csLock;
    bool             locked;
    bool             initialized;
    BYTE             salt[SALT_SIZE];
} CRYPTO_CTX;

CRYPTO_ERROR InitCrypto(const char *password, size_t passwordLen, BYTE *opt_salt);
CRYPTO_ERROR InitCryptoRaw(const BYTE *rawKey, DWORD keyLen, const BYTE *salt);
void         CleanupCrypto(void);
CRYPTO_CTX  *GetCryptoCtx(void);
const char  *GetErrorString(CRYPTO_ERROR err);

CRYPTO_ERROR LockContext(void);
CRYPTO_ERROR UnlockContext(void);

CRYPTO_ERROR EncryptBuffer(CRYPTO_CTX *ctx, const BYTE *plaintext, DWORD plaintextLen,
                           BYTE *ciphertext, DWORD *ciphertextLen, DWORD capacity);

CRYPTO_ERROR DecryptBuffer(CRYPTO_CTX *ctx, const BYTE *ciphertext, DWORD ciphertextLen,
                           BYTE *plaintext, DWORD *plaintextLen);

#define CRYPTO_REQUIRED_CAPACITY(plainLen) ((DWORD)(plainLen) + ENCRYPT_OVERHEAD + AES_BLOCK_SIZE)

#endif /* CRYPTO_H */
