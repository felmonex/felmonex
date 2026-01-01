#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo "=== [GATE 1/4] Compilacion ASan/UBSan + Pruebas Negativas Anti-Bypass ==="
rm -rf build_debug
cmake -S . -B build_debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build_debug -j"$(nproc)"
ctest --test-dir build_debug --output-on-failure
echo "=== [GATE 2/4] Benchmark Red Neuronal ==="
if [ -f bench/eval_neural.c ]; then
    gcc -O2 -std=c11 -Wall -Wextra -Werror -Iinclude bench/eval_neural.c src/core/ns_neural.c -o build_debug/eval_neural -lm
    ./build_debug/eval_neural
else
    echo "[OK] Omitido en edicion open_core."
fi
echo "=== [GATE 3/4] Resiliencia ante Corrupcion CRC32 ==="
mkdir -p /tmp/felmonex_corrupt_home/.felmonex
dd if=/dev/urandom of=/tmp/felmonex_corrupt_home/.felmonex/neural_weights.bin bs=256 count=1 status=none
HOME=/tmp/felmonex_corrupt_home ./build_debug/felmonex --help >/dev/null
rm -rf /tmp/felmonex_corrupt_home /tmp/felmonex_eval_home
echo "[OK] Recuperacion segura verificada."
echo "=== [GATE 4/4] Auditoria de Empaquetado Comercial (.deb) ==="
rm -rf build_debug
./scripts/build_deb.sh
dpkg-deb --info dist/felmonex_1.0.0_amd64.deb | grep -E "Package:|Version:|Architecture:"
echo "=== [CI GATE COMPLETADO AL 100%] ==="
