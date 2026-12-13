# Custodia de la clave HMAC del audit chain (H-003)

## Garantía declarada

Ninguna opción sin TPM protege contra un atacante que YA ejecuta código como
el mismo UID del motor. Todas las opciones protegen contra:
  (a) manipulación del log por OTRO UID (incluido root sin la clave),
  (b) reescritura coordinada del log FUERA de una sesión del motor,
  (c) truncamiento detectable vía seq creciente + anclaje externo.

(a) y (b) REQUIEREN anclaje externo obligatorio. Sin anclaje, un atacante
con la clave (mismo UID) reescribe todo y el verificador acepta.
Este límite se declara en SECURITY.md.

## Formato del registro (compatibilidad)

Registro nuevo:
  {"seq":N,"prev":"<hash64>","payload":{...},"hash":"<sha256_hex>","hmac":"<hmac_hex>"}

- "hash" = SHA-256 del prefijo `{"seq":N,"prev":"...","payload":{...}`.
  Detecta corrupción estructural y flip de bytes.
- "hmac" = HMAC-SHA256 del mismo prefijo con la clave de sesión.
  Detecta reescritura por quien no tiene la clave.

Registro pre-HMAC (logs históricos):
  {"seq":N,"prev":"...","payload":{...},"hash":"<sha256_hex>"}
  El verificador los acepta en modo compatibilidad (--allow-legacy) y los
  marca como "no autenticados". Los nuevos registros SIEMPRE llevan hmac.

## Opciones de custodia

### A — TPM 2.0 (única que resiste mismo-UID)
- Clave de 32 bytes sellada a PCR 7 (Secure Boot) y PCR 14 (MOK).
- TPM2_Unseal al arranque; fail-closed si PCRs no coinciden.
- Requiere /dev/tpm0 + libtss2-esys. No viable en VMs sin vTPM.
- Activación: --require-tpm (opt-in).

### B — Clave efímera en RAM + anclaje externo OBLIGATORIO (default)
- getrandom(2), mlock(), explicit_bzero al cerrar.
- Anclaje obligatorio vía --audit-anchor:
    syslog:<host>:<port>   (TLS)
    stdout                 (Ed25519, pubkey en SECURITY.md)
    file:<path>            (append-only, otro filesystem)
- Sin --audit-anchor y sin TPM: exit(1) con mensaje explicativo.
- Garantía: detecta manipulación entre sesiones y reescritura completa
  posterior. NO protege contra proceso comprometido DURANTE la sesión.

### C — TPM + anclaje (alta seguridad)
- Clave sellada en TPM + anclaje externo.
- Única configuración que resiste mismo-UID Y reescritura completa.

## Decisión por defecto
B con --audit-anchor obligatorio. Si /dev/tpm0 y --require-tpm: C.
Sin TPM y sin --audit-anchor: exit(1).

## Nota sobre kernel keyring (ELIMINADO)
La versión original proponía keyring tipo "logon". Es incorrecta:
keyctl(KEYCTL_READ) no devuelve el payload de claves logon (solo el kernel
las lee), y el tipo "user" es legible por el mismo UID. Descartado.
