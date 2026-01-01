# felmonex Native Tools Reference (27 Tools)

All tools execute under strict scope validation (`fmx_scope`), policy governance (`fmx_policy`), and SHA-256 audit logging (`fmx_audit_chain`).

| Category | Tool Name | Risk | Description |
| :--- | :--- | :---: | :--- |
| **Network & Scan** | `nextscan` | MEDIUM | Full 1–1024 asynchronous TCP `epoll` port scan + banner grabbing + ICMP TTL OS inference |
| | `nextscan_fast` | LOW | Top-24 critical services asynchronous TCP scan |
| | `net_discover` | LOW | Local ARP neighbor discovery with offline MAC OUI vendor resolution |
| | `net_sniff` | LOW | Network interface RX/TX packet & byte telemetry |
| **Web & API** | `web_audit` | MEDIUM | HTTP security headers, TLS posture, and server exposure audit |
| | `waf_probe` | MEDIUM | Web Application Firewall detection and response fingerprinting |
| | `api_fuzz` | HIGH | REST/JSON API endpoint anomaly and boundary probe |
| **Crypto & Protocols** | `tls_audit` | LOW | TLS handshake, cipher suite, and certificate chain inspection |
| | `ssh_audit` | LOW | SSH banner, protocol version, and key exchange posture |
| | `smb_audit` | MEDIUM | SMB dialect and exposure check |
| | `dns_enum` | LOW | DNS record enumeration |
| | `dns_audit` | LOW | DNS security configuration check |
| | `mail_sec_audit` | LOW | SPF, DMARC, and mail server security audit |
| **OSINT & Vulns** | `recon_full` | MEDIUM | Combined OSINT, fast port scan, and web audit pipeline |
| | `osint_audit` | LOW | Passive DNS + external intelligence aggregation |
| | `shodan_recon` | LOW | Passive IP exposure lookup via Shodan InternetDB |
| | `my_vuls` | LOW | Correlate MEDIUM/HIGH/CRITICAL findings stored in POSIX SHM |
| | `cve_lookup` | LOW | Airgapped offline CVE/product lookup (`cve_db.json`) with online fallback |
| | `auth_audit` | LOW | Local SSH daemon and `/etc/shadow` permission hardening check |
| | `hash_audit` | LOW | Cryptographic hash identification and Shannon entropy analysis |
| | `post_audit` | MEDIUM | Post-exploitation exposure and privilege hygiene assessment |
| **Governance & Reports** | `scope_guard` | LOW | Validate target against authorized scope rules |
| | `voi_plan` | LOW | Neural Value-of-Information (VOI) next-action planner |
| | `team_sync` | LOW | Synchronize shared-memory findings state |
| | `export_report` | LOW | Generate structured Markdown audit report |
| | `export_sarif` | LOW | Export findings in **SARIF 2.1.0** format for CI/CD integration |
| | `export_pdf` | LOW | Generate native binary **PDF 1.4** executive report with zero dependencies |
