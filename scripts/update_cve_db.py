#!/usr/bin/env python3
import json
import shutil
import urllib.request
from pathlib import Path

SOURCES = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
]
LOCAL_OUT = Path(__file__).resolve().parent.parent / "data" / "cve_db.json"
SYS_OUT = Path("/opt/felmonex/data/cve_db.json")

def fetch_kev():
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Felmonex-ThreatIntel/1.1",
                "Accept": "application/json"
            })
            with urllib.request.urlopen(req, timeout=15) as resp:
                text = resp.read().decode("utf-8").strip()
                if text.startswith("{"):
                    return json.loads(text)
        except Exception as e:
            print(f"[!] Aviso en {url}: {e}")
    return None

def main():
    print("[*] Sincronizando catalogo oficial CISA KEV (Known Exploited Vulnerabilities)...")
    raw = fetch_kev()
    if not raw:
        print("[!] Sin conexion al feed remoto; conservando base local actual.")
        return

    target_file = SYS_OUT if SYS_OUT.parent.exists() else LOCAL_OUT
    existing = json.loads(target_file.read_text(encoding="utf-8")) if target_file.exists() else []
    seen = {item["cve_id"] for item in existing if "cve_id" in item}
    added = 0

    for v in raw.get("vulnerabilities", []):
        cve_id = v.get("cveID", "").strip()
        if not cve_id or cve_id in seen:
            continue
        vendor = v.get("vendorProject", "unknown").strip().lower().replace(" ", "_")
        product = v.get("product", "unknown").strip().lower().replace(" ", "_")
        existing.append({
            "cve_id": cve_id,
            "cpe": f"cpe:2.3:a:{vendor}:{product}",
            "product": product,
            "max_version": "9999.99.99",
            "cvss": 9.0,
            "severity": "CRITICAL",
            "title": v.get("vulnerabilityName", "").strip(),
            "remediation": v.get("requiredAction", "Aplicar parche oficial del fabricante.").strip()
        })
        seen.add(cve_id)
        added += 1

    payload = json.dumps(existing, indent=2, ensure_ascii=False)
    if LOCAL_OUT.parent.exists():
        LOCAL_OUT.write_text(payload, encoding="utf-8")
    if SYS_OUT.parent.exists():
        try:
            SYS_OUT.write_text(payload, encoding="utf-8")
        except PermissionError:
            pass
    print(f"[OK] Base de inteligencia actualizada: {len(existing)} CVEs totales (+{added} nuevos desde CISA KEV).")

if __name__ == "__main__":
    main()
