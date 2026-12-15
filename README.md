# MISERY

A modular, Windows-based research ransomware built entirely in C. Created for the **SRM AP Malware Fare** competition — Round 3: Stealth & AV Evasion.

![Ransomware Demonstration](assets/demonstration.gif)

---

## Features

- **AES-256-CBC** file encryption with per-file HMAC-SHA-256 integrity
- **RSA-2048-OAEP** key wrapping — decryption impossible without attacker's private key
- **Multi-threaded** encryption engine for fast file processing
- **AMSI + ETW patching** — blinds Windows security telemetry pipeline
- **ntdll unhooking** — restores clean syscall table from disk copy
- **Direct syscalls** — bypasses userland API hooks
- **Dynamic API resolution** — PEB walking + djb2 hashing, minimal IAT footprint
- **Shadow copy destruction** — prevents VSS-based file recovery
- **Multi-layered persistence** — registry Run keys, scheduled task, accessibility backdoors
- **State persistence** — survives reboots, resumes GUI without re-encrypting
- **Obfuscated sleep** — XOR-encrypts .text section during sleep to evade memory scanning
- **PE hardening** — Rich header stripped, timestamp randomized, compiler strings removed
- 24-hour countdown timer with limited decryption attempts

---

## Requirements

- `x86_64-w64-mingw32-gcc` (MinGW cross-compiler)
- `make`
- `python3` (for key setup and post-build strip)

---

## Setup

**1. Generate your RSA keypair:**
```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

**2. Embed the public key:**
```bash
python3 tools/pem2blob.py public.pem > ncrypt/rsa_pubkey_blob.h
```

**3. Build:**
```bash
make
```

**4. Strip compiler artifacts (optional but recommended):**
```bash
python3 tools/strip_strings.py build/misery.exe
```

> Keep `private.pem` safe. Never put it on the victim machine or push it to GitHub.

---

## Decryption

After a victim machine is encrypted, a `misery.key.enc` file is dropped on the desktop.

To recover the AES key:
```bash
python3 tools/unwrap.py private.pem misery.key.enc
```

Paste the output hex string into the GUI decryptor on the victim machine.

---

## Warning

This project is for **educational and authorized security research only**. Do not use it on systems you do not own or have explicit permission to test. The author is not responsible for any misuse or damage caused by this project.

---

## Author

**Jahanzaib Ashraf Mir**  
Cybersecurity Student • Malware Researcher • SRM AP University
