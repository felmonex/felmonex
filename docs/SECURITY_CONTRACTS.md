# Contratos de Seguridad — felmonex / open_core

1. Todo subproceso se lanza con `execve()` y `argv[0]` absoluto, entorno limpio y *allowlist* explícita.
2. Todo path de escritura pasa por `openat2` con `RESOLVE_BENEATH` (o *fallback* seguro con `O_NOFOLLOW` en kernels sin soporte).
3. Toda petición HTTP externa valida la IP resuelta contra el *scope* y fija la conexión a esa IP.
4. Todo secreto de auditoría reside en *keyring* o TPM/memoria protegida, nunca en disco sin control ni expuesto en `/proc`.
5. Toda entrada de usuario se valida en un punto central antes de ejecutarse en cualquier *tool*.
