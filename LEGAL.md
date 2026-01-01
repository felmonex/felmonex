# Licensing & IP Separation

Felmonex is maintained in two physically and legally separated repositories:

1. **Felmonex Open-Core (`open_core`):** Distributed under the GNU Affero General Public License v3.0 (GNU AGPLv3). External contributions are accepted under `CLA.md`.
2. **Felmonex Enterprise (`private_enterprise`):** Distributed under a commercial license bound to node hardware ID (HWID) and expiration timestamp. Includes proprietary modules, native Windows x86_64 builds, VOI scheduling, and PDF/SARIF exporters.

No third-party AGPLv3 code without copyright assignment or CLA coverage is merged into the proprietary codebase.
