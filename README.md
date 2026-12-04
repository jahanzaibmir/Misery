# Misery
Misery is a modular, Windows targeted research ransomware written in pure C that chains multiple attack stages. It avoids static detection by resolving APIs at runtime, executing syscalls directly to bypass security hooks, and encrypting all suspicious strings at compile time. At runtime it patches AMSI and ETW to blind scanning, disables Defender and the firewall, and deletes shadow copies to block file recovery. It establishes persistence through registry hijacks and lock screen accessibility backdoors. The core payload performs multi threaded AES-256-CBC encryption across user directories, drops the decryption key on Desktop. A standalone GUI decryptor is included for file restoration.

## Requirements

gcc

make 

# Compilation

```bash
git clone https://github.com/jahanzaibmir/Misery.git

cd Misery

make 
```

# Warning

This project is for educational and authorized security research only. Do not use it on systems you do not own or have explicit permission to test. The author is not responsible for any misuse or damage resulting from the use of this project.

# About Author

Jahanzaib Ashraf Mir 

Cybersecurity Engineer • Ethical Hacker •  Developer

Built from Scratch


