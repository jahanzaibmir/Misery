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

#ifndef STRENC_H
#define STRENC_H

#include <windows.h>

static inline void SeDec(char *out, const BYTE *enc, size_t len) {
    static const BYTE k[] = { 0xA7, 0x3B, 0xC2, 0x58 };
    for (size_t i = 0; i < len; i++)
        out[i] = (char)(enc[i] ^ k[i & 3]);
    out[len] = '\0';
}

#endif /* STRENC_H */
