# Felmonex Open Core Edition

**Autonomous Cognitive Security & Network Audit Engine written in pure C11.**

Felmonex is a zero-runtime, hardened autonomous security auditing engine designed for Linux (`x86_64`) and airgapped environments. Unlike high-level Python wrappers, Felmonex compiles to a single **~73 KB hardened native binary** with asynchronous `epoll` I/O, raw sockets, POSIX shared-memory governance, local neural inference (GRU + Hebbian learning), and cryptographic SHA-256 audit chains.

---

## Key Capabilities

- **Pure C11 & Hardened Build:** Compiled with `-std=c11 -Wall -Wextra -Werror -pedantic -Wconversion -Wcast-qual -Wvla`, pointer-arithmetic buffer handling, `Full RELRO`, `PIE`, `NX`, `Stack Canary`, and `_FORTIFY_SOURCE=3`.
- **Hybrid Cognitive Engine (Edge AI + ReAct):** Combines local **GRU + Swish + RL** and **Hebbian (16→24→6)** neural networks in shared memory with a ReAct autonomous agent and a **4-worker parallel Swarm** synchronized via `PTHREAD_MUTEX_ROBUST`.
- **27 Native Security & Audit Tools:** Asynchronous TCP/ICMP/DNS scanning, HTTP/WAF/API auditing, TLS/SSH/SMB/Mail security checks, Shannon entropy hash analysis, Value-of-Information (VOI) planning, and native **Markdown**, **SARIF 2.1.0**, and binary **PDF 1.4** report generation.
- **Airgapped Intelligence:** Ships with offline databases (`cve_db.json`, `oui.csv`, `ja4_server.nsdb`, `os.nsdb`) for zero-internet vulnerability and hardware fingerprinting.
- **Cryptographic Governance:** Strict target scope enforcement (`fmx_scope`), interactive risk approvals (`/approve`), anti-SSRF HTTP client, and tamper-evident **SHA-256 audit chain**.
- **Embedded Local WebUI:** Built-in web dashboard bound strictly to `127.0.0.1:8080` (`--webui`).

---

## Open Core vs. Enterprise Edition

| Feature | Open Core Edition (AGPLv3) | Enterprise Edition (Commercial) |
| :--- | :---: | :---: |
| Core C11 Engine (`epoll`, raw sockets, watchdog) | Included | Included |
| 27 Native Audit Tools + Offline CVE/OUI/JA4 DBs | Included | Included + Daily CVE Feeds |
| Local ReAct Agent + GRU/Hebbian Neural Engine | Included | Included + Custom Trained Weights |
| 4-Worker Parallel Swarm over POSIX SHM | Included | Unlimited Multi-Node Swarm |
| SHA-256 Tamper-Evident Audit Chain | Included | Central SIEM Streaming + HSM Signing |
| Native Reports (Markdown, SARIF 2.1.0, PDF 1.4) | Included | White-Label & ISO-27001 / PCI-DSS Mapping |
| Active Exploitation Engine (`exploit_next`) | — | Included |

---

## Quick Start (Linux)

### Dependencies
- C11 compiler (`gcc` or `clang`), `cmake >= 3.20`
- `libssl-dev`, `libcurl4-openssl-dev`

### Build & Run Hardening Audit
```bash
./scripts/hardening_verify.sh
```

### Build Deterministic Debian Package (`.deb`)
```bash
./scripts/build_deb.sh
sudo dpkg -i dist/felmonex_1.0.0_amd64.deb
```

### Usage Examples
```bash
# Interactive Cognitive REPL
./build/felmonex

# Run a specific native tool directly
./build/felmonex --tool cve_lookup openssh
./build/felmonex --tool net_discover

# Launch embedded WebUI on http://127.0.0.1:8080
./build/felmonex --webui
```

---

## Documentation

- [Architecture & Codebase Overview](docs/ARCHITECTURE.md) — How the core, shared memory governance, local AI, and tools work together.
- [Native Tools Reference](docs/TOOLS.md) — List of all 27 built-in tools and their risk levels.

---

## License

**Felmonex Open Core Edition** is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full details.
