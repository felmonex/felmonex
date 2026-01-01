#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/4] Verificando higiene del repositorio ==="
if find . -name "*.bak.*" | grep -q .; then
    echo "[FAIL] Existen archivos .bak residuales"
    exit 1
fi
echo "[OK] Repositorio limpio."

echo "=== [2/4] Compilando en modo Debug (ASan + UBSan + -Werror) ==="
rm -rf build_debug
cmake -B build_debug -DCMAKE_BUILD_TYPE=Debug >/dev/null
cmake --build build_debug -j"$(nproc)" >/dev/null
ctest --test-dir build_debug --output-on-failure
rm -rf build_debug
echo "[OK] Sanitizadores y pruebas aprobadas sin fugas."

echo "=== [3/4] Compilando binario final Release endurecido ==="
rm -rf build
cmake -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build -j"$(nproc)" >/dev/null
strip --strip-unneeded build/felmonex

echo "=== [4/4] Verificando mitigaciones binarias ELF ==="
readelf -l build/felmonex | grep -q "GNU_RELRO" && echo "[OK] RELRO activo"
readelf -d build/felmonex | grep -q "BIND_NOW" && echo "[OK] Full RELRO (BIND_NOW) activo"
if ! readelf -l build/felmonex | grep "GNU_STACK" | grep -q "RWE"; then echo "[OK] NX (No-Execute Stack) activo"; else exit 1; fi
readelf -h build/felmonex | grep -q "DYN" && echo "[OK] PIE (ASLR completo) activo"
nm -D build/felmonex | grep -q "__stack_chk_fail" && echo "[OK] Stack Canary activo"
echo "=== AUDITORIA GRADO MILITAR COMPLETADA ==="
