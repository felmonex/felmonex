# FELMONEX

`ISO C11` · `Linux x86_64 / aarch64` · `Gobernanza Fail-Closed` · `AGPLv3`

**[Español](#español) | [English](#english)**

---

## Español

**Tecnología determinista para auditoría de seguridad, gobernanza operativa y reportes ejecutivos.**

En **Felmonex** creemos que la seguridad informática debe ser clara, verificable y respetuosa con la privacidad de cada organización. Desarrollamos herramientas nativas en **ISO C11** para ayudar a equipos de ingeniería, consultores y auditores a evaluar su infraestructura sin depender de servicios externos, telemetría en la nube ni entornos complejos.

### Nuestro Enfoque

* **Privacidad y Control Total:** Todo el análisis se ejecuta localmente en su equipo. Ningún dato de red, banner o hallazgo sale de su infraestructura.
* **Gobernanza Responsable (*Fail-Closed*):** Cada operación requiere una política activa (`data/governance.json`) y validación explícita del objetivo dentro del alcance autorizado (`data/scope.txt`).
* **Trazabilidad Verificable:** Cada acción se registra en una bitácora secuencial encadenada mediante `SHA-256` y `HMAC-SHA256` (`~/.felmonex/audit_trail.log`).
* **Claridad Técnica y Ejecutiva:** Genera entregables técnicos (`OASIS SARIF 2.1.0`, `JSON`, `Markdown`) y reportes ejecutivos en **PDF 1.4**.

### Métricas Reproducibles (Linux x86_64)

| Métrica | Valor Medido | Detalle Técnico |
| :--- | :--- | :--- |
| **Tamaño del binario** | `178 KB` | ELF nativo (`libc`, `OpenSSL`, `libcurl`) con Full RELRO y PIE |
| **Catálogo de módulos** | `27 módulos` | Escaneo `epoll`, web/HTTP/2, TLS/X.509, SSH/SMB, DNS, CVE local y reportes |
| **Consulta CVE offline** | `~10 ms (0.01s)` | Búsqueda local en `cve_db.json` sin conexión a internet |
| **Generación PDF 1.4** | `~10 ms (0.01s)` | Renderizado vectorial autónomo sin dependencias externas |
| **Pruebas automatizadas** | `4 / 4 suites` | Verificadas con AddressSanitizer (ASan) y UndefinedBehaviorSanitizer (UBSan) |

### Inicio Rápido

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure && sudo cmake --install build --prefix /usr
felmonex --list
felmonex --playbook host
felmonex --webui
```

### Ediciones: Open Core vs. Enterprise

| Capacidad | Open Core (`AGPLv3`) | Felmonex Enterprise (`Comercial / OEM`) |
| :--- | :--- | :--- |
| **Plataformas soportadas** | Linux (`x86_64` / `aarch64`) | **Windows x64 (PE32+ firmado Authenticode)** y Linux |
| **Motor de auditoría ISO C11** | 27 módulos base y playbooks CLI | **Motor Experto Determinista** con mapeo **MITRE ATT&CK / ISO 27001** |
| **Planificación y Deriva** | Ejecución secuencial de playbooks | **Planificador Matemático VOI** y detección de nodos nuevos (*Drift Scan*) |
| **Auditoría profunda y Plugins** | Escaneo estándar de puertos, web y TLS | **Negociación SMBv1/Signing**, evasión WAF, SDK y plugins dinámicos (`.dll`/`.so`) |
| **Consola WebUI y Reportes** | Consola local y PDF 1.4 / SARIF | **Consola Enterprise con Marca Blanca PDF** y licenciamiento offline Ed25519 |
| **Licencia y Soporte** | Código abierto bajo `AGPLv3` | Licencia comercial limpia (sin *copyleft*), integración OEM/MSSP y soporte SLA |

Para evaluaciones corporativas, licenciamiento Enterprise o integración OEM: **`enterprise@felmonex.org`**

#### ¿Qué es Felmonex Enterprise?
Es la plataforma corporativa multiplataforma de auditoría continua, cumplimiento normativo y validación de seguridad en ISO C11 diseñada para empresas, consultoras de ciberseguridad, integradores OEM y operadores de infraestructura crítica.

#### ¿En qué es superior a la edición Open Core?
* **Ejecución Nativa en Windows x64 y Linux:** Binario nativo PE32+ firmado con Authenticode SHA-256 y plugins dinámicos (`.dll`/`.so`) sin requerir WSL ni máquinas virtuales.
* **Inteligencia Determinista y Cumplimiento:** Motor Experto con mapeo automático a **MITRE ATT&CK** e **ISO/IEC 27001**, Planificador Matemático **VOI** (*Value of Information*) y detección de nodos nuevos (*Drift Scan*).
* **Seguridad de Grado Defensa:** **SBOM Criptográfico CycloneDX 1.5** en tiempo real (`sbom_audit`), modo volátil en RAM bloqueada (`--ephemeral-ram` con `mlock`/`VirtualLock` y borrado `OPENSSL_cleanse`) y negociación activa SMBv1/Signing y evasión WAF.
* **SDK Embebible (`libfelmonex`) y Marca Blanca:** ABI C estable lista para integrar en C#, Go, Rust o Python, consola WebUI con Marca Blanca PDF y licenciamiento *air-gapped* Ed25519.

#### ¿Por qué contratar Felmonex Enterprise?
* **Soberanía y Privacidad Absoluta:** Cero nube, cero telemetría y 100 % operativo en redes aisladas (*air-gapped*).
* **Licenciamiento Comercial Limpio y Soporte SLA:** Elimina las restricciones *copyleft* de AGPLv3 para integraciones OEM/MSSP e incluye soporte directo de ingeniería.

---

## English

**Deterministic technology for security auditing, operational governance, and executive reporting.**

At **Felmonex**, we believe cybersecurity should be transparent, verifiable, and respectful of every organization's privacy. We build native **ISO C11** tools designed to help engineering teams, consultants, and auditors assess their infrastructure without external cloud dependencies, telemetry, or heavy runtimes.

### Our Approach

* **Complete Privacy & Control:** All analysis runs locally on your machine. Network topologies, service banners, and findings never leave your infrastructure.
* **Responsible Governance (Fail-Closed):** Every operation requires an active policy (`data/governance.json`) and explicit target validation against the authorized scope (`data/scope.txt`).
* **Verifiable Audit Trail:** Every action is recorded in a sequential log chained with `SHA-256` and `HMAC-SHA256` (`~/.felmonex/audit_trail.log`).
* **Technical & Executive Clarity:** Produces machine-readable deliverables (`OASIS SARIF 2.1.0`, `JSON`, `Markdown`) alongside clean **PDF 1.4** executive reports.

### Reproducible Metrics (Linux x86_64)

| Metric | Measured Value | Technical Detail |
| :--- | :--- | :--- |
| **Binary Footprint** | `178 KB` | Native ELF (`libc`, `OpenSSL`, `libcurl`) with Full RELRO & PIE |
| **Module Coverage** | `27 modules` | `epoll` scanning, HTTP/2 web audit, TLS/X.509, SSH/SMB, DNS, local CVE & reporting |
| **Offline CVE Lookup** | `~10 ms (0.01s)` | Local lookup against `cve_db.json` with zero network traffic |
| **PDF 1.4 Generation** | `~10 ms (0.01s)` | Standalone vector PDF engine with zero external libraries |
| **Automated Testing** | `4 / 4 suites` | Verified under AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) |

### Quick Start

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure && sudo cmake --install build --prefix /usr
felmonex --list
felmonex --playbook host
felmonex --webui
```

### Editions: Open Core vs. Enterprise

| Capability | Open Core (`AGPLv3`) | Felmonex Enterprise (`Commercial / OEM`) |
| :--- | :--- | :--- |
| **Supported Platforms** | Linux (`x86_64` / `aarch64`) | **Native Windows x64 (Authenticode-signed PE32+)** & Linux |
| **ISO C11 Auditing Engine** | 27 core modules & CLI playbooks | **Deterministic Expert Engine** with **MITRE ATT&CK / ISO 27001** mapping |
| **Planning & Drift Detection** | Sequential playbook execution | **Mathematical VOI Planner** & baseline network drift detection |
| **Deep Protocol & Plugins** | Standard port, web, and TLS checks | **Active SMBv1/Signing probe**, WAF evasion vectors, SDK & `.dll`/`.so` plugins |
| **WebUI & Deliverables** | Local console & PDF 1.4 / SARIF | **Enterprise Console with White-Label PDF** & offline Ed25519 licensing |
| **Licensing & Support** | Open-source under `AGPLv3` | Clean commercial license (no copyleft), OEM/MSSP embedding & SLA support |

For enterprise evaluations, commercial licensing, or OEM inquiries: **`enterprise@felmonex.org`**

#### What is Felmonex Enterprise?
It is the cross-platform corporate suite for continuous security auditing, regulatory compliance, and active validation built in pure ISO C11 for enterprises, security consultancies, OEM integrators, and critical infrastructure operators.

#### How is it superior to Open Core?
* **Native Windows x64 & Linux Execution:** Authenticode-signed PE32+ binaries and dynamic plugins (`.dll`/`.so`) with zero WSL or VM overhead.
* **Deterministic Compliance Intelligence:** Expert Engine with automated **MITRE ATT&CK** and **ISO/IEC 27001** mapping, Mathematical **VOI** (*Value of Information*) Planner, and network baseline drift detection.
* **Defense-Grade Security:** Real-time **CycloneDX 1.5 Cryptographic SBOM** (`sbom_audit`), locked volatile RAM mode (`--ephemeral-ram` with `mlock`/`VirtualLock` and `OPENSSL_cleanse`), active SMBv1/Signing checks, and WAF evasion probes.
* **Embeddable SDK (`libfelmonex`) & White-Label:** Stable C ABI ready for C#, Go, Rust, or Python integration, White-Label PDF WebUI console, and offline Ed25519 licensing.

#### Why choose Felmonex Enterprise?
* **Complete Data Sovereignty:** Zero cloud, zero telemetry, and 100% operational in air-gapped environments.
* **Clean Commercial Licensing & SLA Support:** Removes AGPLv3 copyleft restrictions for OEM/MSSP embedding with direct engineering SLA support.
