# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in **felmonex Open Core Edition** (such as memory corruption in network parsers, scope bypass, or sandbox escapes), please report it responsibly:

- **Channel:** Open a private Security Advisory on GitHub (`Security -> Advisories -> Report a vulnerability`) or contact `security@felmonex.local`.
- **Response SLA:** Initial acknowledgment within 48 hours; remediation patch target within 7 days for critical issues.
- **Note:** Only test felmonex against targets explicitly authorized in your governance scope (`fmx_scope`).

## What Felmonex Is / Is Not (Compliance & Scope Declaration)
- **What Felmonex IS:** A deterministic, defensive network reconnaissance, asset discovery, and configuration/vulnerability correlation engine designed for authorized internal auditing and air-gapped compliance verification.
- **What Felmonex IS NOT:** It is **not** an exploitation framework. It contains **zero offensive payloads**, zero shellcode generators, zero credential brute-forcers, and zero command-and-control (C2) capabilities.
- **Hard Scope Guardrail:** All network probes are strictly gated at the transport layer by `scope` validation before packet emission, and every action is recorded in a tamper-evident SHA-256 audit chain.

## Privilege & Attack Surface Mitigations (`cap_net_raw` / `cap_net_admin`)
- Raw socket capabilities are restricted strictly to packet capture and passive/active service fingerprinting modules.
- All untrusted network inputs (HTTP headers, TLS handshakes, JSON CVE catalogs, and host scope strings) are parsed in ISO C11 with `-Wall -Wextra -Wpedantic`, verified clean under **ASan/UBSan**, and continuously tested via **libFuzzer** harnesses.

## Scope & Operational Boundaries

Felmonex is a deterministic network reconnaissance, asset discovery, and offline vulnerability correlation engine.

- **Non-Exploitation Policy:** The codebase contains no exploit payloads, shellcode generators, credential brute-forcing modules, or C2 channels.
- **Transport-Layer Scope Enforcement:** Every outbound probe is validated against the configured target CIDR/host allowlist prior to socket transmission. Out-of-scope targets are dropped and logged.
- **Audit Trail:** Execution events are recorded sequentially in a SHA-256 hash-chained log.
- **Privilege & Parser Hardening:** On Linux, `cap_net_raw` and `cap_net_admin` are restricted to packet capture and fingerprinting routines. Input parsers (HTTP, TLS, JSON, scope) are compiled with `-Wall -Wextra -Wpedantic`, tested under ASan/UBSan, and fuzzed with libFuzzer.
