# FELMONEX

![ISO C11](https://img.shields.io/badge/ISO_C11-Deterministic-0f172a)
![Deterministic](https://img.shields.io/badge/ISO_C11-Deterministic-0f172a)
![Reports](https://img.shields.io/badge/ISO_C11-Deterministic-0f172a)
![License](https://img.shields.io/badge/ISO_C11-Deterministic-0f172a)

**[Español](#español) | [English](#english)**

---

## Español

**Motor determinista de auditoría de seguridad, gobernanza *fail-closed* y generación de informes ejecutivos en ISO C11.**

`felmonex` es un binario nativo para Linux (`x86_64` / `aarch64`) enlazado exclusivamente contra `libc`, `OpenSSL` y `libcurl`. Está diseñado para auditorías internas, redes aisladas (*air-gapped*) y entornos sujetos a acuerdos de confidencialidad (NDA) donde se prohíbe el uso de servicios externos de inteligencia artificial, telemetría en la nube o entornos interpretados.

### Principios de Ingeniería

* **Ejecución Local y Determinista:** Procesamiento íntegramente local sin dependencias de modelos de lenguaje (LLM) ni transmisión de resultados a terceros.
* **Gobernanza *Fail-Closed*:** Toda operación requiere una política válida (`data/governance.json`) y la validación previa del objetivo frente al alcance autorizado (`data/scope.txt`). Ante cualquier ausencia o error de configuración, el motor detiene la ejecución.
* **Trazabilidad Criptográfica:** Registro secuencial de ejecuciones encadenado mediante `SHA-256` y `HMAC-SHA256` (`~/.felmonex/audit_trail.log`) con anclaje externo para la detección de alteraciones.
* **Controles de Proceso y Red:** Aislamiento mediante `seccomp-bpf` y `PR_SET_NO_NEW_PRIVS`, lista blanca estricta de binarios externos (`execve`), validación de resolución DNS frente a *DNS rebinding*, bloqueo de credenciales embebidas (`@`) en URL y escritura segura de archivos (`O_NOFOLLOW`).
* **Entregables Técnicos y Ejecutivos:** Generación nativa de informes vectoriales **PDF 1.4**, **OASIS SARIF 2.1.0** para integración CI/CD, **JSON** y **Markdown**.

### Capacidades y Módulos Nativos (27 Módulos en C11)

* **Descubrimiento y Red:** Escaneo TCP no bloqueante basado en `epoll` (`tcp_scan`, `tcp_scan_fast`), inventario de vecinos locales ARP/ICMP con resolución OUI (`net_discover`), telemetría de interfaces de red (`net_sniff`), enumeración y auditoría DNS (`dns_enum`, `dns_audit`) y reconocimiento integral (`recon_full`).
* **Seguridad Web, TLS y Correo:** Inspección de cabeceras HTTP/2, cookies y rutas expuestas (`web_audit`), detección de WAF (`waf_probe`), enumeración de puntos de acceso REST/GraphQL (`api_fuzz`), verificación de certificados X.509 y protocolos TLS (`tls_audit`), y validación SPF/DMARC (`mail_sec_audit`).
* **Infraestructura y Postura Local:** Revisión de servicios SSH y SMB (`ssh_audit`, `smb_audit`), verificación de endurecimiento local (`post_audit`, `auth_audit` sobre `sshd_config`, `/etc/shadow`, `~/.ssh` y ASLR) y análisis de entropía de Shannon (`hash_audit`).
* **Correlación Offline e Informes:** Consulta de vulnerabilidades sobre base local (`cve_lookup`, `my_vuls` mediante `cve_db.json`), inteligencia pasiva (`osint_audit`, `shodan_recon`), control de alcance (`scope_guard`, `audit_summary`) y exportación de informes (`export_pdf`, `export_report`, `export_md`, `export_sarif`).
* **Consola WebUI y Memoria Compartida:** Interfaz web embebida en `127.0.0.1:8080` (`--webui`) con autenticación por token de sesión, validación CSRF y sincronización mediante memoria compartida POSIX (`PTHREAD_MUTEX_ROBUST`).

### Compilación e Instalación

**Requisitos:** Compilador C11 (`gcc` o `clang`), `cmake` (>= 3.16), `libssl-dev` y `libcurl4-openssl-dev`.

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build --prefix /usr
```

**Uso Básico:**

```bash
felmonex --list
felmonex --playbook host
felmonex --playbook lan --args 127.0.0.1
felmonex --playbook web --args http://127.0.0 --webui
```

---

## English

**Deterministic security auditing, fail-closed governance, and executive reporting engine written in pure ISO C11.**

`felmonex` is a native Linux binary (`x86_64` / `aarch64`) linked strictly against `libc`, `OpenSSL`, and `libcurl`. It is engineered for internal security audits, air-gapped networks, and NDA-restricted environments where external AI APIs, cloud telemetry, and interpreted runtimes are prohibited by policy.

### Engineering Principles

* **Local, Deterministic Execution:** 100% local processing with zero large language model (LLM) dependencies and no outbound telemetry.
* **Fail-Closed Governance:** Every operation requires a valid policy file (`data/governance.json`) and target verification against the authorized scope (`data/scope.txt`). Execution halts immediately if configuration files are missing or malformed.
* **Cryptographic Audit Trail:** Sequential execution logging chained via `SHA-256` and `HMAC-SHA256` (`~/.felmonex/audit_trail.log`) with external anchoring for tamper detection.
* **Process and Network Controls:** Syscall filtering via `seccomp-bpf` and `PR_SET_NO_NEW_PRIVS`, strict external binary allowlisting (`execve`), DNS resolution validation against DNS rebinding, rejection of embedded URL credentials (`@`), and safe file creation (`O_NOFOLLOW`).
* **Technical and Executive Deliverables:** Native generation of standalone vector **PDF 1.4** reports, **OASIS SARIF 2.1.0** for CI/CD pipelines, **JSON**, and **Markdown**.

### Core Capabilities (27 Native C11 Modules)

* **Network & Discovery:** Non-blocking `epoll` TCP port scanning (`tcp_scan`, `tcp_scan_fast`), local ARP/ICMP neighbor inventory with OUI vendor resolution (`net_discover`), network interface telemetry (`net_sniff`), DNS enumeration and auditing (`dns_enum`, `dns_audit`), and full reconnaissance orchestration (`recon_full`).
* **Web, TLS & Mail Security:** HTTP/2 header, cookie, and sensitive path inspection (`web_audit`), WAF detection (`waf_probe`), REST/GraphQL endpoint inspection (`api_fuzz`), X.509 certificate and TLS protocol verification (`tls_audit`), and SPF/DMARC validation (`mail_sec_audit`).
* **Infrastructure & Local Posture:** SSH and SMB service inspection (`ssh_audit`, `smb_audit`), local host hardening checks (`post_audit`, `auth_audit` covering `sshd_config`, `/etc/shadow`, `~/.ssh`, and ASLR), and Shannon entropy analysis (`hash_audit`).
* **Offline Correlation & Reporting:** Local vulnerability lookup (`cve_lookup`, `my_vuls` backed by `cve_db.json`), passive intelligence (`osint_audit`, `shodan_recon`), scope validation (`scope_guard`, `audit_summary`), and multi-format export (`export_pdf`, `export_report`, `export_md`, `export_sarif`).
* **Embedded WebUI & POSIX Shared Memory:** Local operator console at `127.0.0.1:8080` (`--webui`) featuring session-token authentication, CSRF validation, and inter-process synchronization via POSIX shared memory (`PTHREAD_MUTEX_ROBUST`).

### Build & Installation

**Prerequisites:** C11 compiler (`gcc` or `clang`), `cmake` (>= 3.16), `libssl-dev`, and `libcurl4-openssl-dev`.

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build --prefix /usr
```

**Reproducible `.deb` packaging:**

```bash
SOURCE_DATE_EPOCH=0 ./scripts/build_deb.sh
sudo apt install ./dist/felmonex_1.1.0_amd64.deb
```

### Compiler Hardening

Built with `-Wall -Wextra -Werror -pedantic`, `-fstack-protector-strong`, `_FORTIFY_SOURCE=3`, Full RELRO (`-Wl,-z,relro,-z,now`), PIE (`-fPIE`), non-executable stack (`-Wl,-z,noexecstack`), and reproducible builds stripped of local paths and metadata (`-ffile-prefix-map`, `-fno-ident`, `SOURCE_DATE_EPOCH=0`).
