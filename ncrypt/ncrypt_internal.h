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

#ifndef NCRYPT_INTERNAL_H
#define NCRYPT_INTERNAL_H

#include "../crypto.h"
#include "resolver.h"

typedef BOOL (WINAPI *tCryptAcquireContextA)(HCRYPTPROV*, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL (WINAPI *tCryptGenRandom)(HCRYPTPROV, DWORD, BYTE*);
typedef BOOL (WINAPI *tCryptReleaseContext)(HCRYPTPROV, DWORD);
typedef BOOL (WINAPI *tCryptCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH*);
typedef BOOL (WINAPI *tCryptDestroyHash)(HCRYPTHASH);
typedef BOOL (WINAPI *tCryptHashData)(HCRYPTHASH, const BYTE*, DWORD, DWORD);
typedef BOOL (WINAPI *tCryptGetHashParam)(HCRYPTHASH, DWORD, BYTE*, DWORD*, DWORD);
typedef BOOL (WINAPI *tCryptSetHashParam)(HCRYPTHASH, DWORD, const BYTE*, DWORD);
typedef BOOL (WINAPI *tCryptImportKey)(HCRYPTPROV, const BYTE*, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY*);
typedef BOOL (WINAPI *tCryptDestroyKey)(HCRYPTKEY);
typedef BOOL (WINAPI *tCryptDuplicateKey)(HCRYPTKEY, DWORD*, DWORD, HCRYPTKEY*);
typedef BOOL (WINAPI *tCryptSetKeyParam)(HCRYPTKEY, DWORD, const BYTE*, DWORD);
typedef BOOL (WINAPI *tCryptEncrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE*, DWORD*, DWORD);
typedef BOOL (WINAPI *tCryptDecrypt)(HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE*, DWORD*);

#define pCryptAcquireContextA ((tCryptAcquireContextA)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTACQUIRECONTEXTA))
#define pCryptGenRandom       ((tCryptGenRandom)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTGENRANDOM))
#define pCryptReleaseContext  ((tCryptReleaseContext)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTRELEASECONTEXT))
#define pCryptCreateHash      ((tCryptCreateHash)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTCREATEHASH))
#define pCryptDestroyHash     ((tCryptDestroyHash)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTDESTROYHASH))
#define pCryptHashData        ((tCryptHashData)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTHASHDATA))
#define pCryptGetHashParam    ((tCryptGetHashParam)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTGETHASHPARAM))
#define pCryptSetHashParam    ((tCryptSetHashParam)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTSETHASHPARAM))
#define pCryptImportKey       ((tCryptImportKey)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTIMPORTKEY))
#define pCryptDestroyKey      ((tCryptDestroyKey)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTDESTROYKEY))
#define pCryptDuplicateKey    ((tCryptDuplicateKey)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTDUPLICATEKEY))
#define pCryptSetKeyParam     ((tCryptSetKeyParam)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTSETKEYPARAM))
#define pCryptEncrypt         ((tCryptEncrypt)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTENCRYPT))
#define pCryptDecrypt         ((tCryptDecrypt)(void*)RslrResolve(H_MOD_ADVAPI32, H_FN_CRYPTDECRYPT))

extern CRYPTO_CTX g_nctx;
extern bool       g_ninitialized;
extern bool       g_ncs_initialized;

CRYPTO_ERROR NcryptDeriveKeys(HCRYPTPROV hProv,
                              const BYTE *inputKey, DWORD inputLen,
                              const BYTE *salt,
                              HCRYPTKEY *hKey, HCRYPTKEY *hMacKey);

#endif /* NCRYPT_INTERNAL_H */
