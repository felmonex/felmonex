# felmonex

Deterministic network auditing and offline vulnerability correlation engine written in ISO C11.

`felmonex` compiles to a single stripped native binary (~73 KB on Linux `x86_64`) linking exclusively against `libc`, `OpenSSL`, and `libcurl`. It is engineered for air-gapped, restricted, and legacy environments where Python, Node.js, or external runtime dependencies are unavailable or prohibited by policy.

Demo: https://youtu.be

---

## Technical Architecture

* **Network & Protocol Inspection:** Non-blocking `epoll` TCP port scanner, raw ICMP/DNS packet crafting (TTL OS fingerprinting), ARP neighbor discovery with local MAC OUI lookup, and protocol checks for HTTP headers, WAF, REST APIs, TLS, SSH, SMB, DNS, and Mail (SPF/DMARC).
* **Host Configuration & Credential Checks:** Audits `/etc/ssh/sshd_config` directives, `/etc/shadow` permissions, and evaluates password/token hashes via Shannon entropy and format signatures.
* **Offline Correlation:** Uses local lookup tables (`cve_db.json`, `oui.csv`, `ja4_server.nsdb`, `os.nsdb`) to perform CVE matching and service fingerprinting with zero network egress.
* **Process Isolation & Governance:** Coordinates a parallel worker pool over POSIX shared memory (`shm_open` with `PTHREAD_MUTEX_ROBUST` and `EOWNERDEAD` recovery). Enforces strict target allowlists, outbound SSRF filtering, and an append-only `EVP_sha256` audit log.
* **Optional Heuristic Layer:** Core scanning and vulnerability matching are 100% deterministic. An optional, decoupled C11 GRU/Hebbian scoring module is available for supplementary remediation ranking and can be disabled at build or runtime.

---

## Editions

| Capability | Open Core | Enterprise |
| :--- | :--- | :--- |
| Deterministic C11 scanning engine (`epoll`, raw sockets) | Linux (`x86_64`) | Linux (`x86_64`) + Windows (`win64`) |
| Local host posture & basic network checks | Included | Included |
| Cryptographically signed offline feeds (`SHA256.sig` + X.509 cert) | — | Included |
| Modular extension engine & C Plugin SDK (`exploit_next`) | — | Included |
| Policy governance engine (`governance.json`, rate limits, approvals) | Basic | Full Compliance |
| Native standalone PDF 1.4 & OASIS SARIF 2.1.0 reporting | — | Included |
| Session replay, state graph & attack surface correlation | — | Included |
| Commercial support & custom audit rules | — | Included |

For Enterprise licensing, signed offline database feeds, or a 15-day evaluation package for air-gapped environments, contact the maintainer directly.

---

## Build & Usage

```bash
make
./felmonex --help
```


