#!/usr/bin/env python3
"""
Convert an RSA public key PEM file to a C byte array in Microsoft PUBLICKEYBLOB format.
The output can be directly imported with CryptImportKey (advapi32).

Usage: python3 pem2blob.py public.pem > rsa_pubkey_blob.h
"""

import sys
import base64
import struct


def parse_der_integer(data, offset):
    """Parse a DER-encoded INTEGER, return (value_bytes, next_offset)."""
    if data[offset] != 0x02:
        raise ValueError(f"Expected INTEGER tag (0x02), got 0x{data[offset]:02x}")
    offset += 1
    length, offset = parse_der_length(data, offset)
    value = data[offset:offset + length]
    if value[0] & 0x80 == 0 and value[0] == 0x00 and length > 1:
        value = value[1:]
    return value, offset + length


def parse_der_length(data, offset):
    """Parse DER length encoding, return (length, next_offset)."""
    if data[offset] < 0x80:
        return data[offset], offset + 1
    num_bytes = data[offset] & 0x7F
    offset += 1
    length = int.from_bytes(data[offset:offset + num_bytes], 'big')
    return length, offset + num_bytes


def parse_rsa_pubkey_pem(pem_path):
    """Extract modulus and exponent from a PEM RSA public key."""
    with open(pem_path, 'r') as f:
        lines = f.readlines()

    b64 = ''.join(l.strip() for l in lines
                  if not l.startswith('-----'))
    der = base64.b64decode(b64)

    # SubjectPublicKeyInfo SEQUENCE
    offset = 0
    if der[offset] != 0x30:
        raise ValueError("Expected SEQUENCE")
    offset += 1
    _, offset = parse_der_length(der, offset)

    # AlgorithmIdentifier SEQUENCE — skip it
    if der[offset] != 0x30:
        raise ValueError("Expected AlgorithmIdentifier SEQUENCE")
    offset += 1
    algo_len, offset = parse_der_length(der, offset)
    offset += algo_len

    # BIT STRING containing the RSA public key
    if der[offset] != 0x03:
        raise ValueError("Expected BIT STRING")
    offset += 1
    _, offset = parse_der_length(der, offset)
    offset += 1  # skip unused-bits byte

    # Inner SEQUENCE: RSAPublicKey
    if der[offset] != 0x30:
        raise ValueError("Expected RSAPublicKey SEQUENCE")
    offset += 1
    _, offset = parse_der_length(der, offset)

    modulus, offset = parse_der_integer(der, offset)
    exponent, offset = parse_der_integer(der, offset)

    return modulus, exponent


def build_publickeyblob(modulus, exponent):
    """
    Build a Microsoft PUBLICKEYBLOB for CryptImportKey.

    Layout:
      BLOBHEADER (8 bytes):
        bType       = PUBLICKEYBLOB (0x06)
        bVersion    = CUR_BLOB_VERSION (0x02)
        reserved    = 0x0000
        aiKeyAlg    = CALG_RSA_KEYX (0x0000a400)
      RSAPUBKEY (12 bytes):
        magic       = "RSA1" (0x31415352)
        bitlen      = key size in bits
        pubexp      = public exponent
      Modulus (bitlen/8 bytes, little-endian)
    """
    bitlen = len(modulus) * 8
    exp_int = int.from_bytes(exponent, 'big')

    blob = struct.pack('<BBHI',
                       0x06,       # bType = PUBLICKEYBLOB
                       0x02,       # bVersion
                       0x0000,     # reserved
                       0x0000a400) # aiKeyAlg = CALG_RSA_KEYX

    blob += struct.pack('<III',
                        0x31415352,  # magic = "RSA1"
                        bitlen,
                        exp_int)

    # Modulus in little-endian (reverse the big-endian DER bytes)
    blob += bytes(reversed(modulus))

    return blob


def emit_c_array(blob, var_name="g_rsa_pubkey_blob"):
    """Print the blob as a C byte array."""
    print(f"static const BYTE {var_name}[{len(blob)}] = {{")
    for i in range(0, len(blob), 12):
        chunk = blob[i:i+12]
        hex_vals = ', '.join(f'0x{b:02X}' for b in chunk)
        comma = ',' if i + 12 < len(blob) else ''
        print(f"    {hex_vals}{comma}")
    print("};")
    print(f"#define RSA_PUBKEY_BLOB_LEN {len(blob)}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <public.pem>", file=sys.stderr)
        sys.exit(1)

    modulus, exponent = parse_rsa_pubkey_pem(sys.argv[1])
    blob = build_publickeyblob(modulus, exponent)

    print(f"/* RSA-{len(modulus)*8} public key — PUBLICKEYBLOB format for CryptImportKey */")
    print(f"/* Generated from: {sys.argv[1]} */")
    print(f"/* DO NOT commit the corresponding private.pem */")
    emit_c_array(blob)
