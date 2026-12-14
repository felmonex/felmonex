# Changelog / Historial de Cambios

## - 2026-12-13

### Español
* **Seguridad y Gobernanza:** Ejecución *fail-closed* obligatoria (`governance.json` y `seccomp-bpf`), cadena forense `SHA-256` / `HMAC-SHA256` integrada, bloqueo de credenciales embebidas (`@`) en URL, prevención de redirecciones SSRF, validación de nombre de host X.509 (`SSL_set1_host`) y consola WebUI endurecida con apertura automática segura.
* **Estabilidad y Calidad:** Corrección de fugas de memoria en rutas de error, apertura atómica (`O_EXCL`) en memoria compartida POSIX, concurrencia `epoll` ajustada a `RLIMIT_NOFILE`, soporte HTTP/2 *case-insensitive*, filtrado *Soft-404* en `api_fuzz` e informes PDF 1.4 completos. 4/4 pruebas unitarias verificadas con ASan y UBSan.

### English
* **Security & Governance:** Mandatory fail-closed execution (`governance.json` and `seccomp-bpf`), integrated `SHA-256` / `HMAC-SHA256` forensic audit chain, rejection of embedded URL credentials (`@`), SSRF redirect prevention, X.509 hostname verification (`SSL_set1_host`), and hardened local WebUI with safe auto-launch.
* **Stability & Quality:** Fixed memory leaks in error paths, atomic POSIX shared memory initialization (`O_EXCL`), dynamic `epoll` scaling to `RLIMIT_NOFILE`, case-insensitive HTTP/2 header parsing, Soft-404 filtering in `api_fuzz`, and complete PDF 1.4 reporting. 4/4 unit test suites verified with ASan and UBSan.

## - 2025-12-06
* **ES:** Lanzamiento inicial del motor determinista en ISO C11.
* **EN:** Initial release of the deterministic ISO C11 engine.
