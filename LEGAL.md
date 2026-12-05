# Licensing & Intellectual Property Governance

## Dual-Licensing Architecture
Felmonex operates under a strict Open-Core model with complete physical and legal separation:
1. **Felmonex Open-Core (`open_core`):** Licensed under **GNU AGPLv3**. External contributions are governed by `CLA.md` to ensure clean upstream/downstream compatibility.
2. **Felmonex Enterprise (`private_enterprise`):** Licensed under a proprietary commercial agreement (HWID-bound annual subscription). Contains independent enterprise modules, static Windows builds, VOI SHA-256 scheduling, and PDF/SARIF reporting.
3. **Zero Cross-Contamination:** No third-party AGPL code is incorporated into the proprietary Enterprise codebase without explicit copyright ownership or CLA coverage.
