# felmonex Architecture & Codebase Overview

felmonex is a standalone network auditing and security assessment tool written in standard C11 for Linux (`x86_64`). Everything compiles into a single stripped ELF binary (~73 KB `.deb` package) with no Python, Node, or external scripting dependencies.

---

## Directory Layout

- `include/felmonex/` — Public headers defining the interfaces between subsystems (`core.h`, `security.h`, `governance.h`, `net.h`, `ai.h`, `tools.h`).
- `src/core/` — Non-blocking `epoll` TCP scanner, raw ICMP/DNS packet crafting, input sanitization, and execution watchdog.
- `src/security/` — Process hardening (`prctl`, `rlimit`), node hardware ID generation, and SHA-256 append-only audit log.
- `src/governance/` — POSIX shared memory state bus (`PTHREAD_MUTEX_ROBUST`), target scope validation, and risk policy enforcement.
- `src/net/` — `libcurl` HTTP client with SSRF filtering and an embedded localhost WebUI server (`127.0.0.1:8080`).
- `src/ai/` — Local GRU + Swish and Hebbian scoring models in C, ReAct planning loop, persistent skill tracking, and a 4-worker parallel swarm.
- `src/tools/` — 27 built-in audit tools plus native Markdown, SARIF 2.1.0, and binary PDF 1.4 report writers.
- `data/` — Offline lookup databases (`cve_db.json`, MAC OUI prefixes, JA4 TLS fingerprints, OS signatures) for airgapped networks.
- `tests/` & `fuzz/` — 5 CTest unit/integration suites and `libFuzzer` harnesses.

---

## How the Subsystems Fit Together

### Core & Network (`src/core/`, `src/net/`)
- **TCP Scanning (`fmx_epoll.c`):** Uses Linux `epoll` to scan ports asynchronously with bounded timeouts instead of spawning one thread per connection.
- **Raw Sockets (`fmx_net_raw.c`):** Builds ICMP echo probes (to read TTL values for basic OS inference) and raw DNS queries. Installing via `.deb` sets `cap_net_raw` and `cap_net_admin` on the binary so it runs without full root.
- **HTTP & WebUI (`fmx_http.c`, `fmx_webui.c`):** Outbound requests go through `libcurl` with strict protocol allowlisting (`http`/`https`), TLS certificate verification, and destination checks to block SSRF. Passing `--webui` starts a lightweight HTTP/1.1 server on `127.0.0.1:8080` exposing `GET /`, `GET /api/state`, and `POST /api/mission`.

### Governance & Shared Memory (`src/governance/`, `src/security/`)
- **Shared State (`fmx_shm.c`):** Workers share findings and scoring weights through POSIX shared memory (`shm_open` + `mmap`). Access is synchronized with `PTHREAD_MUTEX_ROBUST` so the state recovers cleanly (`EOWNERDEAD`) if a worker thread exits unexpectedly.
- **Scope & Risk Policies (`fmx_scope.c`, `fmx_policy.c`):** Every tool call checks that the target falls inside the authorized scope. High-risk actions are blocked by default unless explicitly unlocked for 5 minutes via `/approve <tool> <target>`.
- **Audit Chain (`fmx_audit_chain.c`):** Every action is appended to a hash-chained log using OpenSSL `EVP_sha256()`, linking each entry to the previous hash so tampering can be detected with `/audit`.

### Local AI & Swarm (`src/ai/`)
- **Neural Scoring (`fmx_neural.c`, `fmx_skills.c`):** Implements a small recurrent GRU cell (with Swish activation) and a `16 -> 24 -> 6` Hebbian matrix stored in shared memory. Together with exponential moving average (EMA) skill tracking, this prioritizes which tools to run next without needing cloud APIs.
- **Deterministic Orchestration & Shared Memory (`fmx_tools_registry.c`, `fmx_shm.c`):** Executes deterministic playbooks (`lan`, `web`, `host`) and 27 native C11 modules under strict fail-closed policy enforcement (`fmx_policy.c`), writing FNV-1a deduplicated findings into POSIX shared memory (`PTHREAD_MUTEX_ROBUST`) with HMAC-SHA256 tamper-evident audit logging.

### Offline Data & Reporting (`src/tools/`, `data/`)
- **Airgapped Lookups:** `cve_lookup` queries `data/cve_db.json` locally before falling back to external APIs, and `net_discover` resolves MAC addresses against `data/mac_prefixes/oui.csv`.
- **Report Exporters (`fmx_report.c`):** Generates Markdown reports, OASIS SARIF 2.1.0 JSON for CI pipelines, and standalone PDF 1.4 files directly in C without external PDF libraries.

---

## Build & Testing Conventions

- Compiled under ISO C11 (`-std=c11`) with `-Wall -Wextra -Werror -pedantic -Wconversion -Wcast-qual -Wvla`.
- Dynamic buffers are accessed via pointer arithmetic (`*(ptr + i)`) with no variable-length arrays (VLAs).
- `./scripts/hardening_verify.sh` builds a `Debug` target with `-fsanitize=address,undefined`, runs all 5 `ctest` suites, builds the stripped `Release` binary (`Full RELRO`, `PIE`, `NX`, `Stack Canary`, `_FORTIFY_SOURCE=3`), and verifies ELF security headers with `readelf` and `nm`.
