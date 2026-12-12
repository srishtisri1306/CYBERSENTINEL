import httpx
from backend.app.database import get_conn


def main():
    with get_conn() as conn:
        conn.execute("DELETE FROM investigations WHERE status = 'failed'")
        conn.execute("DELETE FROM correlations WHERE investigation_id LIKE 'INV-%' AND investigation_id NOT IN (SELECT id FROM investigations)")

    client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=180.0)

    print("1. COLLECT (CISA KEV)...", flush=True)
    r1 = client.post("/api/intelligence/collect", json={"source_ids": ["cisa_kev"]})
    d1 = r1.json()
    print("   status=", d1.get("status"), "inserted=", d1.get("inserted_count"), "errors=", d1.get("errors"), flush=True)
    if d1.get("findings"):
        print("   sample=", d1["findings"][0].get("title"), d1["findings"][0].get("cve_ids"), flush=True)

    print("2. INVESTIGATE CVE-2024-3400...", flush=True)
    r2 = client.post("/api/investigate/cve", json={"cve_id": "CVE-2024-3400", "asset_exposure": "internet_facing"})
    d2 = r2.json()
    print(
        "   id=", d2.get("id"),
        "status=", d2.get("status"),
        "score=", d2.get("risk_assessment", {}).get("score"),
        "cat=", d2.get("risk_assessment", {}).get("category"),
        "kev=", d2.get("findings", {}).get("in_cisa_kev"),
        "cvss=", d2.get("findings", {}).get("cvss_score"),
        "epss=", d2.get("findings", {}).get("epss_score"),
        "errors=", d2.get("errors"),
        flush=True,
    )

    print("3. INVESTIGATE DOMAIN example.com...", flush=True)
    r3 = client.post("/api/investigate/domain", json={"indicator": "example.com"})
    d3 = r3.json()
    print(
        "   id=", d3.get("id"),
        "status=", d3.get("status"),
        "class=", d3.get("classification"),
        "score=", d3.get("risk_assessment", {}).get("score"),
        "errors=", d3.get("errors"),
        flush=True,
    )

    print("4. PDF, STATS, CORRELATIONS...", flush=True)
    r_pdf = client.get(f"/api/reports/{d2['id']}/pdf")
    r_stats = client.get("/api/dashboard/stats")
    r_corr = client.get("/api/correlations")
    print(
        "   pdf_ok=", r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF"),
        "pdf_bytes=", len(r_pdf.content),
        "metrics=", r_stats.json()["metrics"],
        "corr_nodes=", len(r_corr.json()["nodes"]),
        "corr_edges=", len(r_corr.json()["edges"]),
        flush=True,
    )


if __name__ == "__main__":
    main()
