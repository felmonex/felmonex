# FELMONEX

**Deterministic Network Auditing, Governance & Executive Reporting Engine in Pure ISO C11.**

`felmonex` compiles to a single hardened native binary (~156 KB on Linux `x86_64`) linking exclusively against `libc`, `OpenSSL`, and `libcurl`. Engineered for **enterprise security consulting, air-gapped networks, and NDA-restricted environments** where external AI APIs, cloud telemetry, Python, or Node.js runtimes are prohibited by policy.

---

## Why Deterministic ISO C11?

* **Zero Data Exfiltration & NDA Compliance:** 100% local execution with zero external AI calls or telemetry. Sensitive topologies, banners, and vulnerability findings never leave the host.
* **Audit-Grade Reproducibility:** Identical inputs produce identical, verifiable outputs across pre-remediation and post-remediation audits.
* **Fail-Closed Governance:** Enforces strict target allowlists (`data/scope.txt`), outbound SSRF filtering, TTL-bound operator approvals (`data/governance.json`), and an append-only `EVP_sha256` hash-chained audit trail (`~/.felmonex/audit_trail.log`).
* **Board-Ready & DevSecOps Deliverables:** Generates standalone **PDF 1.4 executive reports** (KPI scorecards, P1–P3 remediation matrix, vector LAN topology map) alongside **OASIS SARIF 2.1.0**, **JSON**, and **Markdown**.

---

## Core Architecture & 27 Native Modules

* **Network & Discovery (`epoll` & Raw Sockets):** Non-blocking TCP port scanner (`port_scan`), ARP neighbor discovery with local MAC OUI lookup (`net_discover`), ICMP/DNS TTL OS fingerprinting (`os_fingerprint`), traceroute (`traceroute`), DNS enumeration (`dns_enum`), and full orchestration (`recon_full`).
* **Web, API & Mail Security:** HTTP security headers (`http_headers`), WAF detection (`waf_detect`), REST API fuzzing (`api_fuzz`), directory discovery (`dir_fuzz`), XSS/SQLi/SSL/web audits (`xss_scan`, `sqli_scan`, `ssl_audit`, `web_audit`), and email posture (`mail_audit` for SPF/DMARC).
* **Infrastructure & Host Posture:** TLS/JA4 fingerprinting (`tls_fp`), SSH/SMB checks (`ssh_audit`, `smb_enum`), local host hardening (`host_audit` for `sshd_config`, `/etc/shadow`, SUID/SGID), and Shannon entropy credential analysis (`hash_audit`).
* **Offline Intelligence & Reporting:** Local CVE correlation (`cve_lookup`, `my_vuls` via `cve_db.json`) and multi-format reporting (`export_pdf`, `export_report`, `export_json`, `export_sarif`).
* **Local WebUI & POSIX SHM IPC:** Embedded zero-dependency HTTP operator console (`--webui`) backed by POSIX shared memory (`shm_open` with `PTHREAD_MUTEX_ROBUST` recovery).

---

## Quick Start

### Build & Install (Linux `x86_64`)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j\$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

### Usage Examples

```bash
# List all 27 deterministic C11 modules
felmonex --list

# Run a single module against an authorized target in data/scope.txt
felmonex --tool http_headers --args http://127.0.0.1:8080

# Generate a standalone executive PDF 1.4 report
felmonex --tool export_pdf --args /tmp/felmonex_executive_report.pdf

# Launch the local operator WebUI (127.0.0.1:8080)
felmonex --webui
```

---

## Security & Hardening

Built with `-Wall -Wextra -Werror`, stack protector (`-fstack-protector-strong`), `_FORTIFY_SOURCE=3`, Full RELRO (`-Wl,-z,relro,-z,now`), and Position Independent Executable (`-fPIE`).

### Deterministic Playbooks (One-Command Audit + Executive PDF)

```bash
# Host hardening, SSH posture, CVE correlation & PDF report
felmonex --playbook host

# LAN discovery, fast TCP port scan, CVE correlation & PDF report
felmonex --playbook lan --args 127.0.0.1

# Web headers, WAF probe, TLS audit, CVE correlation & PDF report
felmonex --playbook web --args http://127.0.0.1:8080
```

### Build Debian/Ubuntu/Mint `.deb` Package

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j\$(nproc)
(cd build && cpack -G DEB)
sudo apt install ./build/felmonex_1.1.0_amd64.deb
```
