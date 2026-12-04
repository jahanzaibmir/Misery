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

extern CRYPTO_CTX g_nctx;
extern bool       g_ninitialized;
extern bool       g_ncs_initialized;

CRYPTO_ERROR NcryptDeriveKeys(HCRYPTPROV hProv,
                              const BYTE *inputKey, DWORD inputLen,
                              const BYTE *salt,
                              HCRYPTKEY *hKey, HCRYPTKEY *hMacKey);

#endif /* NCRYPT_INTERNAL_H */
