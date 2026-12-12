import re
from typing import Optional
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from .config import settings
from .correlation_engine import build_correlation_graph
from .database import get_conn, json_loads_safe
from .investigation_service import (
    collect_live_intelligence,
    get_investigation_by_id,
    investigate_cve,
    investigate_indicator,
    list_investigations,
)
from .report_generator import generate_report_pdf
from .schemas import (
    CollectIntelligenceRequest,
    CveInvestigateRequest,
    DomainInvestigateRequest,
    IpInvestigateRequest,
)
from .tinyfish_service import tinyfish_service

router = APIRouter(prefix="/api")


@router.get("/health")
def health_check():
    tf_key = settings.tinyfish_api_key
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "version": settings.VERSION,
        "tinyfish_configured": tinyfish_service.is_configured(),
        "tinyfish_key_prefix_ok": tf_key.startswith("sk-tinyfish-") if tf_key else False,
        "tinyfish_key_length": len(tf_key),
        "gemini_configured": bool(settings.gemini_api_key),
    }


@router.get("/sources")
def list_sources():
    return {"sources": settings.INTELLIGENCE_SOURCES}


@router.get("/dashboard/stats")
def dashboard_stats():
    with get_conn() as conn:
        total_findings = conn.execute("SELECT COUNT(*) FROM threat_findings").fetchone()[0]
        critical_vulns = conn.execute(
            "SELECT COUNT(*) FROM threat_findings WHERE LOWER(severity) = 'critical'"
        ).fetchone()[0]
        high_risk_findings = conn.execute(
            "SELECT COUNT(*) FROM threat_findings WHERE LOWER(severity) IN ('critical', 'high')"
        ).fetchone()[0]
        kev_count = conn.execute(
            "SELECT COUNT(*) FROM threat_findings WHERE LOWER(source_name) LIKE '%kev%' OR LOWER(exploitation_status) LIKE '%kev%' OR LOWER(exploitation_status) LIKE '%confirm%'"
        ).fetchone()[0]
        suspicious_indicators = conn.execute(
            "SELECT COUNT(*) FROM investigations WHERE investigation_type IN ('domain', 'ip', 'url') AND (LOWER(classification) LIKE '%malicious%' OR LOWER(classification) LIKE '%suspicious%')"
        ).fetchone()[0]
        total_investigations = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM threat_findings GROUP BY severity"
        ).fetchall()
        severity_breakdown = [
            {"severity": r["severity"] or "Unknown", "count": r["cnt"]} for r in sev_rows
        ]

        src_rows = conn.execute(
            "SELECT source_name, COUNT(*) as cnt FROM threat_findings GROUP BY source_name ORDER BY cnt DESC LIMIT 8"
        ).fetchall()
        source_breakdown = [
            {"source": r["source_name"], "count": r["cnt"]} for r in src_rows
        ]

        activity_rows = conn.execute(
            "SELECT substr(created_at, 1, 10) as day, COUNT(*) as cnt FROM threat_findings GROUP BY day ORDER BY day ASC LIMIT 14"
        ).fetchall()
        inv_activity_rows = conn.execute(
            "SELECT substr(created_at, 1, 10) as day, COUNT(*) as cnt FROM investigations GROUP BY day ORDER BY day ASC LIMIT 14"
        ).fetchall()

        days_map: dict[str, dict[str, int | str]] = {}
        for r in activity_rows:
            d = r["day"]
            days_map.setdefault(d, {"date": d, "findings": 0, "investigations": 0})
            days_map[d]["findings"] = r["cnt"]
        for r in inv_activity_rows:
            d = r["day"]
            days_map.setdefault(d, {"date": d, "findings": 0, "investigations": 0})
            days_map[d]["investigations"] = r["cnt"]

        recent_findings_rows = conn.execute(
            "SELECT * FROM threat_findings ORDER BY id DESC LIMIT 6"
        ).fetchall()
        recent_inv_rows = conn.execute(
            "SELECT id, investigation_type, target, status, risk_score, risk_category, classification, created_at FROM investigations ORDER BY created_at DESC LIMIT 6"
        ).fetchall()

    recent_findings = [
        {
            "id": r["id"],
            "title": r["title"],
            "source_name": r["source_name"],
            "source_url": r["source_url"],
            "published_date": r["published_date"],
            "cve_ids": json_loads_safe(r["cve_ids_json"], []),
            "description": r["description"],
            "threat_category": r["threat_category"],
            "severity": r["severity"],
            "exploitation_status": r["exploitation_status"],
            "created_at": r["created_at"],
        }
        for r in recent_findings_rows
    ]

    recent_investigations = [dict(r) for r in recent_inv_rows]

    return {
        "metrics": {
            "total_findings": total_findings,
            "critical_vulnerabilities": critical_vulns,
            "high_risk_findings": high_risk_findings,
            "known_exploited": kev_count,
            "suspicious_indicators": suspicious_indicators,
            "total_investigations": total_investigations,
        },
        "severity_breakdown": severity_breakdown,
        "source_breakdown": source_breakdown,
        "activity_timeline": [days_map[k] for k in sorted(days_map.keys())],
        "recent_findings": recent_findings,
        "recent_investigations": recent_investigations,
        "tinyfish_configured": tinyfish_service.is_configured(),
    }


@router.get("/intelligence/feed")
def get_intelligence_feed(
    q: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    clauses = []
    params: list[object] = []

    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(title LIKE ? OR description LIKE ? OR cve_ids_json LIKE ? OR affected_technologies_json LIKE ?)")
        params.extend([like, like, like, like])
    if severity and severity.lower() != "all":
        clauses.append("LOWER(severity) = ?")
        params.append(severity.lower())
    if source and source.lower() != "all":
        clauses.append("LOWER(source_name) LIKE ?")
        params.append(f"%{source.lower()}%")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM threat_findings {where_sql} ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
        distinct_sources = [
            r[0]
            for r in conn.execute("SELECT DISTINCT source_name FROM threat_findings ORDER BY source_name").fetchall()
        ]

    items = [
        {
            "id": r["id"],
            "title": r["title"],
            "source_name": r["source_name"],
            "source_url": r["source_url"],
            "published_date": r["published_date"],
            "cve_ids": json_loads_safe(r["cve_ids_json"], []),
            "description": r["description"],
            "affected_technologies": json_loads_safe(r["affected_technologies_json"], []),
            "threat_category": r["threat_category"],
            "severity": r["severity"],
            "exploitation_status": r["exploitation_status"],
            "mitre_techniques": json_loads_safe(r["mitre_techniques_json"], []),
            "created_at": r["created_at"],
        }
        for r in rows
    ]

    return {"items": items, "total": len(items), "sources": distinct_sources}


@router.post("/intelligence/collect")
async def trigger_collect_intelligence(req: CollectIntelligenceRequest):
    return await collect_live_intelligence(req.source_ids, req.topic_filter)


@router.post("/investigate/cve")
async def api_investigate_cve(req: CveInvestigateRequest):
    return await investigate_cve(req.cve_id, req.asset_exposure or "unknown")


@router.post("/investigate/domain")
async def api_investigate_domain(req: DomainInvestigateRequest):
    ind_type = "url" if req.indicator.startswith(("http://", "https://")) else "domain"
    return await investigate_indicator(req.indicator, ind_type)


@router.post("/investigate/ip")
async def api_investigate_ip(req: IpInvestigateRequest):
    return await investigate_indicator(req.ip_address, "ip")


@router.get("/investigations")
def api_list_investigations(limit: int = Query(default=50, ge=1, le=200)):
    items = list_investigations(limit=limit)
    return {"items": items, "total": len(items)}


@router.get("/investigations/{inv_id}")
def api_get_investigation(inv_id: str):
    item = get_investigation_by_id(inv_id)
    if not item:
        raise HTTPException(status_code=404, detail=f"Investigation {inv_id} not found.")
    return item


@router.get("/reports/{inv_id}/pdf")
def api_download_report_pdf(inv_id: str):
    item = get_investigation_by_id(inv_id)
    if not item:
        raise HTTPException(status_code=404, detail=f"Investigation {inv_id} not found.")
    pdf_bytes = generate_report_pdf(item["report"])
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", item["target"]).strip("_")[:32] or "target"
    filename = f"CyberSentry_{inv_id}_{safe_target}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/correlations")
def api_global_correlations(limit: int = Query(default=120, ge=1, le=400)):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM correlations ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    edges = [dict(r) for r in rows]
    graph = build_correlation_graph(edges)
    return {**graph, "total_edges": len(edges)}


@router.get("/correlations/{inv_id}")
def api_investigation_correlations(inv_id: str):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM correlations WHERE investigation_id = ? ORDER BY id ASC",
            (inv_id,),
        ).fetchall()
    edges = [dict(r) for r in rows]
    graph = build_correlation_graph(edges)
    return {"investigation_id": inv_id, **graph, "total_edges": len(edges)}
