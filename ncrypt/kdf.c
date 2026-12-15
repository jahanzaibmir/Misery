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

#include "ncrypt_internal.h"
#include "../ncrypt/strenc.h"
#include <string.h>


static const BYTE kdf_aes_ctx[] = {
    0xCA, 0x52, 0xB1, 0x3D, 0xD5, 0x42, 0xEF, 0x39,
    0xC2, 0x48, 0xEF, 0x33, 0xC2, 0x42
};

static const BYTE kdf_hmac_ctx[] = {
    0xCA, 0x52, 0xB1, 0x3D, 0xD5, 0x42, 0xEF, 0x30,
    0xCA, 0x5A, 0xA1, 0x75, 0xCC, 0x5E, 0xBB
};


static CRYPTO_ERROR KdfDeriveRaw(HCRYPTPROV hProv,
                                 const BYTE *ctxEnc, DWORD ctxLen,
                                 const BYTE *inputKey, DWORD inputLen,
                                 const BYTE *salt,
                                 BYTE outKey[AES_KEY_SIZE_256]) {
    char ctx[32];
    SeDec(ctx, ctxEnc, ctxLen);

    HCRYPTHASH hHash = 0;
    CRYPTO_ERROR err = CRYPTO_SUCCESS;
    DWORD klen = AES_KEY_SIZE_256;

    if (!pCryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        err = CRYPTO_ERR_KEY_GEN; goto done;
    }
    if (!pCryptHashData(hHash, (BYTE *)ctx, ctxLen, 0) ||
        !pCryptHashData(hHash, inputKey, inputLen, 0) ||
        !pCryptHashData(hHash, salt, SALT_SIZE, 0)) {
        err = CRYPTO_ERR_KEY_GEN; goto done;
    }
    if (!pCryptGetHashParam(hHash, HP_HASHVAL, outKey, &klen, 0)) {
        err = CRYPTO_ERR_KEY_GEN; goto done;
    }

done:
    SecureZeroMemory(ctx, sizeof(ctx));
    if (hHash) pCryptDestroyHash(hHash);
    return err;
}


CRYPTO_ERROR NcryptDeriveKeys(HCRYPTPROV hProv,
                              const BYTE *inputKey, DWORD inputLen,
                              const BYTE *salt,
                              HCRYPTKEY *hKey, HCRYPTKEY *hMacKey)
{
    BYTE aesKey[AES_KEY_SIZE_256];
    BYTE hmacKey[AES_KEY_SIZE_256];
    CRYPTO_ERROR err = CRYPTO_SUCCESS;

    if (!inputKey) return CRYPTO_ERR_INVALID_PARAM;

    err = KdfDeriveRaw(hProv, kdf_aes_ctx, sizeof(kdf_aes_ctx),
                       inputKey, inputLen, salt, aesKey);
    if (err != CRYPTO_SUCCESS) goto cleanup;

    err = KdfDeriveRaw(hProv, kdf_hmac_ctx, sizeof(kdf_hmac_ctx),
                       inputKey, inputLen, salt, hmacKey);
    if (err != CRYPTO_SUCCESS) goto cleanup;

    struct {
        PUBLICKEYSTRUC hdr;
        DWORD          keylen;
        BYTE           key[AES_KEY_SIZE_256];
    } blob;
    blob.hdr.bType    = PLAINTEXTKEYBLOB;
    blob.hdr.bVersion = CUR_BLOB_VERSION;
    blob.hdr.reserved = 0;
    blob.hdr.aiKeyAlg = CALG_AES_256;
    blob.keylen       = AES_KEY_SIZE_256;
    memcpy(blob.key, aesKey, AES_KEY_SIZE_256);

    if (!pCryptImportKey(hProv, (BYTE *)&blob, sizeof(blob), 0, 0, hKey)) {
        err = CRYPTO_ERR_KEY_GEN; goto cleanup;
    }

    memcpy(blob.key, hmacKey, AES_KEY_SIZE_256);
    if (!pCryptImportKey(hProv, (BYTE *)&blob, sizeof(blob), 0, 0, hMacKey)) {
        pCryptDestroyKey(*hKey); *hKey = 0;
        err = CRYPTO_ERR_KEY_GEN; goto cleanup;
    }

cleanup:
    SecureZeroMemory(aesKey, sizeof(aesKey));
    SecureZeroMemory(hmacKey, sizeof(hmacKey));
    SecureZeroMemory(&blob, sizeof(blob));
    return err;
}
