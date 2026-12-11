#!/usr/bin/env bash
set -euo pipefail
export SOURCE_DATE_EPOCH=0

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG="felmonex"
VER=$(grep -m1 "project(felmonex VERSION" CMakeLists.txt | sed -E "s/.*VERSION ([0-9.]+).*/\1/")
ARCH="amd64"
STAGE="$(mktemp -d /tmp/felmonex_deb.XXXXXX)"
OUT="${ROOT_DIR}/dist"

trap 'rm -rf "$STAGE"' EXIT

"${ROOT_DIR}/scripts/hardening_verify.sh"

cmake -B "${ROOT_DIR}/build_release" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "${ROOT_DIR}/build_release" -j"$(nproc)" >/dev/null
strip --strip-unneeded "${ROOT_DIR}/build_release/felmonex"

chmod 0755 "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/local/bin" "$STAGE/opt/felmonex/bin" "$STAGE/opt/felmonex/data" "$STAGE/opt/felmonex/scripts"

install -m 755 "${ROOT_DIR}/build_release/felmonex" "$STAGE/opt/felmonex/bin/felmonex"
ln -sf /opt/felmonex/bin/felmonex "$STAGE/usr/local/bin/felmonex"

cp -rf "${ROOT_DIR}/data/"* "$STAGE/opt/felmonex/data/"
cp -rf "${ROOT_DIR}/scripts/"* "$STAGE/opt/felmonex/scripts/"
chmod 755 "$STAGE/opt/felmonex/scripts/"*.sh 2>/dev/null || true

cat << CTRL > "$STAGE/DEBIAN/control"
Package: felmonex
Version: ${VER}
Section: net
Priority: optional
Architecture: amd64
Depends: libc6, libcurl4, libssl3
Maintainer: felmonex Engineering <security@felmonex.local>
Description: Plataforma autonoma de auditoria y validacion continua en C11 con enjambre ReAct, IA neuronal local (GRU/Hebbian) y gobernanza SHA-256.
CTRL

cat << 'POST' > "$STAGE/DEBIAN/postinst"
#!/usr/bin/env bash
set -e
chmod 755 /opt/felmonex /opt/felmonex/bin /opt/felmonex/bin/felmonex
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw,cap_net_admin+ep /opt/felmonex/bin/felmonex || true
fi
chmod -R a+rX /opt/felmonex/data
echo "[+] felmonex v${VER} Release instalado. Ejecuta 'felmonex --help'."
POST
chmod 755 "$STAGE/DEBIAN/postinst"

mkdir -p "$OUT"
find "$STAGE" -exec touch -h -d "@0" {} +
dpkg-deb --build --root-owner-group "$STAGE" "$OUT/${PKG}_${VER}_${ARCH}.deb"
(cd "$OUT" && sha256sum "${PKG}_${VER}_${ARCH}.deb" > SHA256SUMS)
echo "[OK] PAQUETE .DEB v${VER} LISTO:"
ls -lh "$OUT/${PKG}_${VER}_${ARCH}.deb"
