# FELMONEX

[![Watch Demo on YouTube](https://shields.io)](https://www.youtube.com/watch?v=xwXEk19jnuc)
![ISO C11](https://shields.io)
![Zero AI](https://shields.io)
![Reporting](https://shields.io)

**Deterministic Network Auditing, Governance & Executive Reporting Engine in Pure ISO C11.**

`felmonex` compiles to a single hardened native binary (`140K` on Linux `x86_64`) linking exclusively against `libc`, `OpenSSL`, and `libcurl`. Engineered for **enterprise security consulting, air-gapped networks, and NDA-restricted environments** where external AI APIs, cloud telemetry, Python, or Node.js runtimes are prohibited by policy.

---

## Live Demo (Unedited Terminal Walkthrough)

Watch the full 2-minute demonstration on YouTube: **[Felmonex — Air-Gapped Security Auditing Engine in Pure ISO C11](https://www.youtube.com/watch?v=xwXEk19jnuc)**

* **0:00** — Zero-Dependency ELF Footprint & Offline CVE Lookup (`3.4ms`)
* **0:15** — Fail-Closed Governance & Strict Scope Enforcement (`scope.txt` + `governance.json`)
* **0:24** — Tamper-Evident `EVP_sha256` Forensic Audit Chain
* **0:38** — Multi-Worker Parallel Orchestration over POSIX Shared Memory
* **1:04** — Native Dual Reporting (OASIS SARIF 2.1.0 + Standalone Vector PDF 1.4)
* **1:18** — Local Host Posture & Shannon Entropy Secret Detection
* **1:28** — Linux Capabilities (No-Root Raw Probes)
* **1:38** — Cross-Platform Portability

---

## Why Deterministic ISO C11?

* **Zero Data Exfiltration & NDA Compliance:** 100% local execution with zero external AI calls or telemetry. Sensitive topologies, banners, and vulnerability findings never leave the host.
* **Audit-Grade Reproducibility:** Identical inputs produce identical, verifiable outputs across pre-remediation and post-remediation audits.
* **Fail-Closed Governance:** Enforces strict target allowlists (`data/scope.txt`), outbound SSRF filtering, TTL-bound operator approvals (`data/governance.json`), and an append-only `EVP_sha256` hash-chained audit trail (`~/.felmonex/audit_trail.log`).
* **Board-Ready & DevSecOps Deliverables:** Generates standalone **PDF 1.4 executive reports** (KPI scorecards, P1–P3 remediation matrix, vector LAN topology map) alongside **OASIS SARIF 2.1.0**, **JSON**, and **Markdown**.

---

## Core Architecture & 27 Native Modules

* **Network & Discovery (`epoll` & Raw Sockets):** Non-blocking TCP port scanner (`tcp_scan`, `tcp_scan_fast`), ARP/ICMP neighbor discovery with local MAC OUI lookup (`net_discover`), packet capture (`net_sniff`), DNS enumeration/audit (`dns_enum`, `dns_audit`), and full orchestration (`recon_full`).
* **Web, API & Mail Security:** HTTP security headers and path audit (`web_audit`), WAF detection (`waf_probe`), REST/GraphQL API inspection (`api_fuzz`), authentication audit (`auth_audit`), TLS/SSL inspection (`tls_audit`), and email posture (`mail_sec_audit` for SPF/DKIM/DMARC).
* **Infrastructure & Host Posture:** SSH/SMB checks (`ssh_audit`, `smb_audit`), local host hardening (`post_audit` for `sshd_config`, `/etc/shadow`, ASLR), and Shannon entropy credential analysis (`hash_audit`).
* **Offline Intelligence & Reporting:** Local CVE correlation (`cve_lookup`, `my_vuls` via `cve_db.json`), OSINT/CT correlation (`osint_audit`, `shodan_recon`), and multi-format reporting (`export_pdf`, `export_report`, `export_md`, `export_sarif`).
* **Local WebUI & POSIX SHM IPC:** Embedded zero-dependency HTTP operator console (`--webui`) backed by POSIX shared memory (`shm_open` with `PTHREAD_MUTEX_ROBUST` recovery).

---

## Quick Start

### Build & Install (Linux `x86_64`)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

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
cmake --build build -j$(nproc)
(cd build && cpack -G DEB)
sudo apt install ./build/felmonex_1.1.0_amd64.deb
```

---

## Security & Hardening

Built with `-Wall -Wextra -Werror`, stack protector (`-fstack-protector-strong`), `_FORTIFY_SOURCE=3`, Full RELRO (`-Wl,-z,relro,-z,now`), Position Independent Executable (`-fPIE`), and reproducible stripped builds (`SOURCE_DATE_EPOCH=0`).
