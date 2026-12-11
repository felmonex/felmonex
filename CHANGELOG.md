# Changelog

Todos los cambios notables en Felmonex se documentan aquí.
El formato se basa en [Keep a Changelog](https://keepachangelog.com/es/1.0.0/).

## [1.1.0] - 2026-12-10

### Fortalecimiento de la Arquitectura (Hardening)
Esta versión consolida el motor determinista con un enfoque en la robustez del
procesamiento de red y la solidez de la cadena de auditoría.

- **Gestión de memoria y concurrencia**: Optimización del motor `epoll` con una
  máquina de estados determinista para el manejo de descriptores concurrentes.
- **Validación de entrada estricta**: Nuevo parser de parámetros con validación
  de rangos y sanitización de URLs y objetivos.
- **Hardening del servidor WebUI**: Validación de origen en el endpoint de
  ejecución y ciclo de vida seguro del socket de escucha.
- **Integridad en reportes**: Generación de PDF con sanitización de caracteres
  y límites estrictos en la tabla de objetos, garantizando la integridad
  binaria del documento.
- **Criptografía robusta**: Verificación estricta de cadena TLS y manejo de
  timeouts a nivel de handshake y lectura de banners para no bloquear el motor.
- **Gobernanza de políticas**: Serialización segura de logs de auditoría y
  enriquecimiento del parser de riesgos (soporte multiidioma).
- **Herramientas de build**: Pipeline reproducible con versión dinámica,
  extracción automática de versión desde CMake y empaquetado `.deb` firmado.

### Mantenimiento
- `.gitignore` ampliado para excluir binarios, respaldos y logs de build.
- Timestamps de archivos fuente unificados para builds reproducibles.
- Eliminados archivos de respaldo (`.bak`) del repositorio.
- La versión en la WebUI se inyecta dinámicamente desde `CMakeLists.txt`.

### Calidad
- 4/4 suites de tests unitarios pasando (`core`, `security`, `governance`, `tools`).
- Verificación de mitigaciones ELF (RELRO, BIND_NOW, NX, PIE, Stack Canary).
- Binario auditado con sanitizadores ASan y UBSan (sin fugas ni UB).

## [1.0.0] - 2025-12-06
- Versión inicial del motor determinista en ISO C11.
