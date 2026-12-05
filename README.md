# felmonex

Self-contained network auditing and security assessment tool written in ISO C11 for Linux (`x86_64`).

felmonex compiles to a single stripped ELF binary (~73 KB `.deb` package) linking only against `libc`, `OpenSSL`, and `libcurl`. It is designed for environments where installing Python, Node, or heavy runtime dependencies is impractical or disallowed.

---

## Overview

- **Network & Protocol Auditing:** Non-blocking `epoll` TCP port scanner, raw ICMP/DNS packet crafting (TTL OS inference), ARP neighbor discovery with local MAC OUI vendor lookup, and checks for HTTP headers, WAF, REST APIs, TLS, SSH, SMB, DNS, and Mail (SPF/DMARC).
- **Local Host Checks:** Inspects `/etc/ssh/sshd_config` posture, `/etc/shadow` permissions, and evaluates password/token hashes via Shannon entropy and format signatures.
- **Airgapped Operation:** Ships with local lookup tables (`data/cve_db.json`, `oui.csv`, `ja4_server.nsdb`, `os.nsdb`) so CVE matching and device fingerprinting work without internet access.
- **Concurrency & Governance:** Coordinates a 4-worker parallel pool (`recon`, `web`, `crypto`, `vuln`) over POSIX shared memory (`shm_open` + `PTHREAD_MUTEX_ROBUST` with `EOWNERDEAD` recovery). Enforces target allowlists (`fmx_scope`), blocks high-risk tools unless explicitly unlocked for 5 minutes (`/approve`), filters outbound HTTP against SSRF, and records every action in an append-only `EVP_sha256` hash chain.
- **Local Scoring & Agent Loop:** Uses lightweight C11 GRU/Swish and Hebbian (`16 -> 24 -> 6`) scoring models alongside a ReAct loop to prioritize tools offline (with optional OpenAI-compatible endpoint support via `FMX_LLM_URL`).
- **Reporting & Interfaces:** Exports findings to Markdown, OASIS SARIF 2.1.0, and standalone binary PDF 1.4. Includes an interactive console REPL, direct CLI execution (`--tool`), and a localhost web UI bound to `127.0.0.1:8080` (`--webui`).

---

## Codebase Layout

```text
include/felmonex/   Public headers (core, security, governance, net, ai, tools)
src/core/           epoll scanner, raw ICMP/DNS sockets, host sanitization, watchdog
src/security/       prctl/rlimit hardening, SHA-256 audit chain, node HWID
src/governance/     POSIX SHM bus, target scope allowlist, risk policy gate
src/net/            libcurl HTTP client (anti-SSRF) and embedded localhost WebUI
src/ai/             GRU/Hebbian scoring, skill tracking, ReAct loop, 4-worker swarm
src/tools/          27 built-in audit modules and Markdown/SARIF/PDF writers
data/               Offline CVE JSON, MAC OUI CSV, JA4 & OS fingerprint tables
tests/              5 CTest suites (run under ASan + UBSan)
fuzz/               libFuzzer harnesses for JSON and scope parsers
scripts/            Hardening verification and deterministic .deb build scripts
```

---

## Build & Hardening Details

- Compiled with `-std=c11 -Wall -Wextra -Werror -pedantic -Wconversion -Wcast-qual -Wvla`.
- Dynamic buffers use explicit pointer arithmetic (`*(buf + i)`) with zero variable-length arrays (VLAs).
- Release builds are stripped and hardened with `Full RELRO` (`BIND_NOW`), `PIE`, `NX`, `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full`, and `_FORTIFY_SOURCE=3`.
- Installing the `.deb` runs `setcap cap_net_raw,cap_net_admin+ep` on `/opt/felmonex/bin/felmonex` so raw network probes run without full root privileges.

---

## Installation (Linux `x86_64`)

### Debian / Ubuntu / Kali / Linux Mint (`.deb`)

```bash
GH="https://github.com/felmonex/felmonex"

wget "$GH/releases/download/v1.0.0/felmonex_1.0.0_amd64.deb"
wget "$GH/releases/download/v1.0.0/SHA256SUMS"

sha256sum -c SHA256SUMS

sudo apt install ./felmonex_1.0.0_amd64.deb

```

### From Source

Requires `gcc` or `clang`, `cmake >= 3.20`, `libssl-dev`, and `libcurl4-openssl-dev`.

```bash
git clone https://github.com/felmonex/felmonex.git
cd felmonex
./scripts/hardening_verify.sh
```

---

## Usage

```bash
# Interactive console
felmonex

# Run a single tool directly
felmonex --tool net_discover
felmonex --tool cve_lookup openssh
felmonex --tool nextscan_fast 127.0.0.1

# Start local web dashboard (127.0.0.1:8080)
felmonex --webui
```

---

## Performance Benchmarks (Linux x86_64)

End-to-end process execution times measured across 5 consecutive runs on Linux (`x86_64`), including process hardening (`prctl`), POSIX shared memory initialization, tool execution, and clean teardown:

| Operation | Min Latency | Avg Latency (5 runs) | Notes |
| :--- | :---: | :---: | :--- |
| `cve_lookup openssh` | **3.49 ms** | 3.76 ms | Offline JSON lookup (`cve_db.json`) |
| `export_pdf` | **3.51 ms** | 3.95 ms | Native binary PDF 1.4 generation |
| `voi_plan` | **3.77 ms** | 3.97 ms | Local Hebbian (`16->24->6`) scoring |
| `net_discover` | **3.78 ms** | 4.04 ms | `/proc/net/arp` + IEEE OUI vendor lookup |
| `nextscan_fast 127.0.0.1` | **4.26 ms** | 4.40 ms | Non-blocking `epoll` TCP top-24 port scan |

---

## Enterprise Edition & Commercial Licensing

While the core engine is available under **GNU AGPLv3** for open auditing and community use, an **Enterprise / OEM Edition** (`-DFMX_ENTERPRISE=ON`) is available for commercial deployment, SaaS integration, or full IP acquisition:

- **Extended Exploitation & Runtime SDK (`libexploit_next`):** Proprietary modules, automated verification workflows, and extended JSON assessment profiles.
- **Cross-Platform Support:** Native Windows compatibility layer alongside Linux `x86_64`.
- **Clean IP & Commercial Terms:** 100% authored in-house with zero third-party code encumbrances (external PRs disabled). Available for commercial dual-licensing, OEM sensor embedding, or full IP transfer.

For commercial licensing, OEM integration, or acquisition inquiries, please contact the author directly via GitHub profile or open a confidential inquiry.

---

## Documentation

- [Architecture & Internals](docs/ARCHITECTURE.md)
- [Native Tools Reference (27 Tools)](docs/TOOLS.md)

---

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

## Enterprise & Commercial Licensing

For commercial licensing, air-gapped Windows x86_64 builds, technical evaluations, or security inquiries, contact:

- **Email:** felmo0@proton.me
