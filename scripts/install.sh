#!/usr/bin/env sh
set -eu

PREFIX="/opt/felmonex"
REPO_URL="https://github.com"
TMP_DIR="$(mktemp -d /tmp/felmonex_install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "=== Instalador / Actualizador Rapido Felmonex ==="
if [ -f "CMakeLists.txt" ] && [ -d "src" ]; then
    SRC_DIR="$(pwd)"
else
    echo "[1/4] Descargando ultima version desde GitHub..."
    git clone --depth 1 "$REPO_URL" "$TMP_DIR/felmonex"
    SRC_DIR="$TMP_DIR/felmonex"
fi

echo "[2/4] Compilando motor ISO C11..."
cmake -S "$SRC_DIR" -B "$TMP_DIR/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$TMP_DIR/build" -j"$(nproc 2>/dev/null || echo 2)"

echo "[3/4] Ejecutando pruebas de integridad (ctest)..."
ctest --test-dir "$TMP_DIR/build" --output-on-failure

echo "[4/4] Instalando en $PREFIX y aplicando capacidades de red..."
sudo mkdir -p "$PREFIX/bin" "$PREFIX/data"
sudo install -m 0755 "$TMP_DIR/build/felmonex" "$PREFIX/bin/felmonex"
sudo cp -rf "$SRC_DIR/data/"* "$PREFIX/data/"
sudo ln -sf "$PREFIX/bin/felmonex" /usr/local/bin/felmonex
if command -v setcap >/dev/null 2>&1; then
    sudo setcap cap_net_raw,cap_net_admin+ep "$PREFIX/bin/felmonex" || true
fi

echo "=== Instalacion completada: ejecuta 'felmonex' o 'felmonex --webui' ==="
