# Export Control & Classification

- **Category:** Defensive network auditing and configuration assessment software.
- **Cryptography:** Relies exclusively on standard operating system cryptographic providers (OpenSSL on POSIX; Windows CNG `bcrypt.dll` and `CRYPT32.dll` on Windows) for SHA-256 integrity checks, TLS verification, and Authenticode signature validation. No custom cryptographic algorithms are implemented.
- **Restrictions:** Contains no intrusion, exploitation, or weaponized payloads.
