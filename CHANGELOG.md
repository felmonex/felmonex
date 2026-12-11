# Changelog

Todos los cambios notables en Felmonex seran documentados aqui.
El formato esta basado en Keep a Changelog (https://keepachangelog.com/es/1.0.0/).

## [1.1.0] - 2026-12-10

### Security Hardening (Auditoria Forense)
- main.c: Validacion estricta de puertos (strtol), eliminacion de TOCTOU con access(), y validacion de ruta del PDF.
- fmx_epoll.c: Maquina de estados (SLOT_FREE, SLOT_IN_FLIGHT) que elimina condiciones de carrera y el doble decremento de inflight.
- fmx_webui.c: Race Condition en SIGINT eliminada, filtro anti-SSRF en /api/run, cierre seguro del socket y version dinamica en el HTML.
- fmx_scan.c: Validacion de longitud de objetivos para evitar truncamientos silenciosos.
- fmx_report.c: Prevencion de Inyeccion PDF, buffer de escape a 2048 bytes y limite en la tabla xref.
- fmx_web.c: Correccion de persistencia de CURLOPT_NOBODY y validacion de longitud de URL.
- fmx_policy.c: Eliminacion de fallo silencioso en audit log y sinonimos de riesgo en espanol.
- fmx_crypto_net.c: Verificacion TLS real (SSL_VERIFY_PEER), timeouts en SSL/SSH via poll, y correccion de un Use-After-Free.

### Housekeeping
- .gitignore ampliado para binarios, respaldos y logs.
- Timestamps de los fuentes unificados.
- Archivos .bak eliminados del repositorio.
- Version dinamica en la WebUI inyectada desde CMake.

### Quality Assurance
- 4/4 suites de tests unitarios pasando (core, security, governance, tools).

## [1.0.0] - 2025-12-06
- Version inicial del motor determinista en ISO C11.
