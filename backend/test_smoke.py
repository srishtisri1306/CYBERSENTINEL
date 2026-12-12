import asyncio
import httpx

from backend.app.main import app
from backend.app.database import get_conn, init_db
from backend.app.risk_engine import score_cve, score_indicator
from backend.app.correlation_engine import extract_entities


async def run_smoke_tests():
    print("STEP 0: init_db", flush=True)
    init_db()
    print("STEP 1: ASGITransport", flush=True)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health & Sources
        print("STEP 2: GET /api/health", flush=True)
        r_health = await client.get("/api/health")
        assert r_health.status_code == 200, r_health.text
        health = r_health.json()
        assert health["status"] == "ok"
        print("PASS health:", health, flush=True)

        r_sources = await client.get("/api/sources")
        assert r_sources.status_code == 200
        assert len(r_sources.json()["sources"]) == 8
        print("PASS sources count:", len(r_sources.json()["sources"]))

        # 2. Dashboard stats
        r_stats = await client.get("/api/dashboard/stats")
        assert r_stats.status_code == 200
        print("PASS dashboard metrics:", r_stats.json()["metrics"])

        # 3. Validation checks
        r_bad_cve = await client.post("/api/investigate/cve", json={"cve_id": "invalid-cve"})
        assert r_bad_cve.status_code == 422
        r_bad_domain = await client.post("/api/investigate/domain", json={"indicator": "not a domain"})
        assert r_bad_domain.status_code == 422
        r_bad_ip = await client.post("/api/investigate/ip", json={"ip_address": "999.999.999.999"})
        assert r_bad_ip.status_code == 422
        print("PASS input validation (CVE, Domain, IP)")

        # 4. Failed/unconfigured TinyFish graceful handling (TEST 9)
        if not health["tinyfish_configured"]:
            r_collect = await client.post("/api/intelligence/collect", json={"source_ids": ["cisa_kev"]})
            assert r_collect.status_code == 200
            data_collect = r_collect.json()
            assert data_collect["status"] == "failed"
            assert len(data_collect["errors"]) >= 1
            print("PASS graceful unconfigured TinyFish handling:", data_collect["errors"][0][:80])

            r_cve = await client.post("/api/investigate/cve", json={"cve_id": "CVE-2024-3400"})
            assert r_cve.status_code == 200
            inv_data = r_cve.json()
            assert inv_data["id"].startswith("INV-")
            print("PASS graceful CVE error handling + persistence:", inv_data["id"], inv_data["status"])

            # Verify PDF report generation works even on partial/incomplete investigation (TEST 8)
            r_pdf = await client.get(f"/api/reports/{inv_data['id']}/pdf")
            assert r_pdf.status_code == 200
            assert r_pdf.headers["content-type"] == "application/pdf"
            assert r_pdf.content.startswith(b"%PDF")
            print("PASS PDF generation bytes:", len(r_pdf.content))

            # Clean up synthetic failed test record so dashboard starts clean
            with get_conn() as conn:
                conn.execute("DELETE FROM investigations WHERE id = ?", (inv_data["id"],))
                conn.execute("DELETE FROM correlations WHERE investigation_id = ?", (inv_data["id"],))

    # 5. Risk engine & correlation unit checks
    cve_risk = score_cve(
        cvss_score=10.0,
        epss_score=0.92,
        in_cisa_kev=True,
        confirmed_exploitation=True,
        asset_exposure="internet_facing",
        source_count=3,
        has_description=True,
    )
    assert cve_risk["score"] >= 85 and cve_risk["category"] == "Critical"

    unknown_ind, unknown_cls = score_indicator(
        indicator_type="domain",
        malicious_hits=0,
        suspicious_hits=0,
        clean_hits=0,
        report_count=0,
        source_count=2,
        evidence_items=[],
    )
    assert "Unknown" in unknown_cls
    assert unknown_ind["score"] < 25

    ents = extract_entities("LockBit exploited CVE-2024-3400 using T1190 from 192.0.2.10")
    assert "CVE-2024-3400" in ents["cves"]
    assert "T1190" in ents["mitre"]
    assert "LockBit" in ents["malware"]
    print("PASS risk_engine & correlation_engine unit checks")


if __name__ == "__main__":
    asyncio.run(run_smoke_tests())
