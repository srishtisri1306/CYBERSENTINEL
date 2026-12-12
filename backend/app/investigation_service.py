import asyncio
import hashlib
import json
import re
import uuid
from typing import Any, Optional
from urllib.parse import quote
import httpx

from .config import settings
from .correlation_engine import correlate_target, extract_entities
from .database import get_conn, json_loads_safe, log_activity, utc_now_iso
from .report_generator import build_structured_report
from .risk_engine import score_cve, score_indicator
from .tinyfish_service import TinyFishResult, tinyfish_service


def _new_investigation_id() -> str:
    return f"INV-{uuid.uuid4().hex[:8].upper()}"


def _normalize_severity(raw: Any, cvss: Optional[float] = None) -> str:
    if isinstance(raw, str) and raw.strip():
        s = raw.strip().lower()
        if "crit" in s:
            return "Critical"
        if "high" in s:
            return "High"
        if "med" in s:
            return "Medium"
        if "low" in s:
            return "Low"
        if "info" in s:
            return "Informational"
    if cvss is not None:
        if cvss >= 9.0:
            return "Critical"
        if cvss >= 7.0:
            return "High"
        if cvss >= 4.0:
            return "Medium"
        if cvss > 0:
            return "Low"
        return "Informational"
    return "Unknown"


def _to_str_list(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        return [x.strip() for x in val.split(",") if x.strip()]
    return [str(val).strip()]


def _parse_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        match = re.search(r"(\d+(?:\.\d+)?)", val)
        if match:
            try:
                return float(match.group(1))
            except ValueError:
                return None
    return None


def _compute_dedup_hash(title: str, source_url: str, cves: list[str], source_name: str) -> str:
    base = f"{title.strip().lower()}|{source_url.strip().lower()}"
    if cves and len(cves) == 1:
        base = f"{cves[0].upper()}|{source_name.strip().lower()}|{title.strip().lower()[:60]}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def _extract_items_from_tinyfish(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("items", "findings", "articles", "vulnerabilities", "advisories", "results", "entries"):
            val = data.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if any(k in data for k in ("title", "cve_id", "description", "summary")):
            return [data]
    return []


def _build_source_goal(source: dict[str, Any], topic_filter: Optional[str]) -> str:
    focus = f" Focus specifically on threats related to '{topic_filter}'." if topic_filter else ""
    src_id = source["id"]
    nav_hint = ""
    if src_id == "nvd":
        nav_hint = "Navigate to recent published CVEs or search results (do not stop on a generic homepage if no CVEs are shown)."
    elif src_id == "cisa_kev":
        nav_hint = "Look at the Known Exploited Vulnerabilities catalog table sorted by most recent Date Added."
    elif src_id == "mitre_attack":
        nav_hint = "Navigate to recent updates, techniques, or threat groups."
    elif src_id == "alienvault_otx":
        nav_hint = "Look at recent public threat pulses and indicators."
    elif src_id == "urlhaus":
        nav_hint = "Look at the most recent malicious URLs/payloads feed entries."
    else:
        nav_hint = "Examine the latest cybersecurity advisories, vulnerability write-ups, or threat intelligence posts."

    return (
        f"Research {source['name']} ({source['url']}). {nav_hint}{focus} "
        "Extract up to 5 recent, verified cybersecurity findings. Return ONLY valid JSON with key 'items' "
        "containing an array of objects with fields: "
        "title (string), source_name (string), published_date (string), cve_ids (array of CVE strings), "
        "description (string, 1-3 sentences), affected_technologies (array of strings), "
        "threat_category (string), severity (Critical/High/Medium/Low/Unknown), "
        "exploitation_status (string), mitre_techniques (array of Txxxx strings if mentioned), "
        "and source_url (exact original URL to the advisory or entry)."
    )


async def collect_live_intelligence(
    source_ids: list[str],
    topic_filter: Optional[str] = None,
) -> dict[str, Any]:
    source_map = {s["id"]: s for s in settings.INTELLIGENCE_SOURCES}
    selected = [source_map[sid] for sid in source_ids if sid in source_map]
    if not selected:
        selected = [s for s in settings.INTELLIGENCE_SOURCES if s.get("default_selected")]

    sem = asyncio.Semaphore(3)

    async def query_source(src: dict[str, Any]) -> tuple[dict[str, Any], TinyFishResult]:
        async with sem:
            res = await tinyfish_service.run_automation(
                source=src["name"],
                url=src["url"],
                goal=_build_source_goal(src, topic_filter),
            )
            return src, res

    results = await asyncio.gather(*(query_source(src) for src in selected))

    inserted = 0
    duplicates = 0
    saved_items: list[dict[str, Any]] = []
    source_statuses: list[dict[str, Any]] = []
    errors: list[str] = []

    now = utc_now_iso()
    with get_conn() as conn:
        for src, tf_res in results:
            meta = tf_res.to_meta()
            if not tf_res.ok:
                errors.append(f"{src['name']}: {tf_res.error}")
                source_statuses.append({**meta, "extracted_count": 0})
                continue

            raw_items = _extract_items_from_tinyfish(tf_res.data)
            src_count = 0
            for item in raw_items:
                title = str(item.get("title") or item.get("vulnerabilityName") or item.get("cve_id") or "").strip()
                if not title:
                    continue
                item_url = str(item.get("source_url") or item.get("url") or src["url"]).strip()
                desc = str(item.get("description") or item.get("summary") or item.get("shortDescription") or "").strip()
                cves = sorted(
                    {
                        c.upper()
                        for c in (
                            _to_str_list(item.get("cve_ids"))
                            + _to_str_list(item.get("cve_id"))
                            + extract_entities(f"{title} {desc}")["cves"]
                        )
                        if re.match(r"^CVE-\d{4}-\d{4,}$", c.upper())
                    }
                )
                tech = _to_str_list(item.get("affected_technologies") or item.get("affected_products") or item.get("vendorProject"))
                mitre = sorted(
                    {
                        m.upper()
                        for m in (_to_str_list(item.get("mitre_techniques")) + extract_entities(f"{title} {desc}")["mitre"])
                    }
                )
                severity = _normalize_severity(item.get("severity"), _parse_float(item.get("cvss_score")))
                if src["id"] == "cisa_kev" and severity == "Unknown":
                    severity = "High"
                exploitation = str(
                    item.get("exploitation_status")
                    or ("Confirmed Exploited (CISA KEV)" if src["id"] == "cisa_kev" else "Not specified")
                ).strip()
                pub_date = str(item.get("published_date") or item.get("dateAdded") or "Not available").strip()
                category = str(item.get("threat_category") or src["category"]).strip()
                src_name = str(item.get("source_name") or src["name"]).strip()

                dedup_hash = _compute_dedup_hash(title, item_url, cves, src_name)
                existing = conn.execute(
                    "SELECT id FROM threat_findings WHERE dedup_hash = ?",
                    (dedup_hash,),
                ).fetchone()
                if existing:
                    duplicates += 1
                    continue

                cur = conn.execute(
                    """
                    INSERT INTO threat_findings (
                        dedup_hash, title, source_name, source_url, published_date,
                        cve_ids_json, description, affected_technologies_json,
                        threat_category, severity, exploitation_status,
                        mitre_techniques_json, raw_evidence_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dedup_hash,
                        title,
                        src_name,
                        item_url,
                        pub_date,
                        json.dumps(cves),
                        desc,
                        json.dumps(tech),
                        category,
                        severity,
                        exploitation,
                        json.dumps(mitre),
                        json.dumps(item),
                        now,
                    ),
                )
                inserted += 1
                src_count += 1
                saved_items.append(
                    {
                        "id": cur.lastrowid,
                        "title": title,
                        "source_name": src_name,
                        "source_url": item_url,
                        "published_date": pub_date,
                        "cve_ids": cves,
                        "description": desc,
                        "affected_technologies": tech,
                        "threat_category": category,
                        "severity": severity,
                        "exploitation_status": exploitation,
                        "mitre_techniques": mitre,
                        "created_at": now,
                    }
                )

            source_statuses.append({**meta, "extracted_count": src_count})

    # Correlate newly inserted findings (deduplicated by target)
    seen_targets: set[str] = set()
    for finding in saved_items[:15]:
        t = finding["cve_ids"][0] if finding["cve_ids"] else finding["title"][:60]
        if t in seen_targets:
            continue
        seen_targets.add(t)
        correlate_target(
            investigation_id=f"FEED-{finding['id']}",
            target=t,
            target_type="cve" if finding["cve_ids"] else "advisory",
            text_corpus=f"{finding['title']} {finding['description']}",
            extracted_cves=finding["cve_ids"],
            extracted_tech=finding["affected_technologies"],
            extracted_mitre=finding["mitre_techniques"],
            primary_source_url=finding["source_url"],
        )

    log_activity(
        "collect_intelligence",
        ",".join(s["id"] for s in selected),
        "completed" if inserted > 0 or not errors else "partial_error",
        f"inserted={inserted} duplicates={duplicates} errors={len(errors)}",
    )

    return {
        "status": "completed" if not errors else ("partial" if inserted > 0 or len(errors) < len(selected) else "failed"),
        "inserted_count": inserted,
        "duplicate_count": duplicates,
        "findings": saved_items,
        "source_statuses": source_statuses,
        "errors": errors,
    }


def _dedup_links(links: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for link in links:
        u = str(link.get("url") or "").strip()
        if not u or u in seen:
            continue
        seen.add(u)
        out.append({"source": str(link.get("source") or "Source"), "url": u})
    return out


async def _fetch_epss(cve_id: str) -> tuple[Optional[float], Optional[float], Optional[str]]:
    """Fetch official FIRST EPSS probability for a CVE (public unauthenticated JSON API)."""
    url = f"https://api.first.org/data/v1/epss?cve={quote(cve_id)}"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url)
        if resp.status_code == 200:
            payload = resp.json()
            rows = payload.get("data") or []
            if rows:
                epss_val = _parse_float(rows[0].get("epss"))
                percentile = _parse_float(rows[0].get("percentile"))
                return epss_val, percentile, url
    except Exception:
        pass
    return None, None, None


async def _fetch_nvd_api_fallback(cve_id: str) -> Optional[dict[str, Any]]:
    """Fallback to official NIST NVD 2.0 JSON API if TinyFish NVD lookup fails or times out."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id)}"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
        if resp.status_code != 200:
            return None
        vulns = resp.json().get("vulnerabilities") or []
        if not vulns:
            return None
        cve = vulns[0].get("cve") or {}
        descs = [d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
        metrics = cve.get("metrics") or {}
        cvss_score = None
        cvss_vector = None
        severity = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            arr = metrics.get(key) or []
            if arr:
                cvss_data = arr[0].get("cvssData") or {}
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString")
                severity = cvss_data.get("baseSeverity") or arr[0].get("baseSeverity")
                break
        refs = [r.get("url") for r in cve.get("references", [])[:5] if r.get("url")]
        weaknesses = []
        for w in cve.get("weaknesses", []):
            for d in w.get("description", []):
                if d.get("value") and d["value"] != "NVD-CWE-noinfo":
                    weaknesses.append(d["value"])
        return {
            "cve_id": cve_id,
            "description": descs[0] if descs else "",
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "severity": severity,
            "published_date": (cve.get("published") or "")[:10] or "Not available",
            "last_modified_date": (cve.get("lastModified") or "")[:10] or "Not available",
            "affected_products": [],
            "weaknesses": weaknesses,
            "references": refs,
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    except Exception:
        return None


async def _fetch_cisa_kev_fallback(cve_id: str) -> Optional[dict[str, Any]]:
    """Fallback to official CISA KEV JSON feed if TinyFish CISA KEV lookup fails or times out."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
        if resp.status_code != 200:
            return None
        for entry in resp.json().get("vulnerabilities", []):
            if str(entry.get("cveID") or "").upper() == cve_id.upper():
                return {
                    "in_kev": True,
                    "date_added": entry.get("dateAdded"),
                    "due_date": entry.get("dueDate"),
                    "vendor_project": entry.get("vendorProject"),
                    "product": entry.get("product"),
                    "known_ransomware_campaign_use": entry.get("knownRansomwareCampaignUse"),
                    "required_action": entry.get("requiredAction"),
                    "notes": entry.get("notes"),
                }
        return {"in_kev": False}
    except Exception:
        return None


async def investigate_cve(cve_id: str, asset_exposure: str = "unknown") -> dict[str, Any]:
    inv_id = _new_investigation_id()
    now = utc_now_iso()
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    kev_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

    nvd_goal = (
        f"Examine the NVD detail page for {cve_id} at {nvd_url}. "
        "Extract ONLY verified information visible on the page. Return JSON with keys: "
        "cve_id (string), description (string), cvss_score (number or null), "
        "cvss_vector (string or null), severity (Critical/High/Medium/Low/Not available), "
        "published_date (string), last_modified_date (string), "
        "affected_products (array of CPE/product strings), weaknesses (array of CWE strings), "
        "references (array of reference URLs), source_url (string)."
    )
    kev_goal = (
        f"On CISA Known Exploited Vulnerabilities Catalog ({kev_url}), search or filter the catalog for '{cve_id}'. "
        f"Determine whether {cve_id} is listed in CISA KEV. Return JSON with keys: "
        "in_kev (boolean), date_added (string or null), due_date (string or null), "
        "vendor_project (string or null), product (string or null), "
        "known_ransomware_campaign_use (string or null), required_action (string or null), notes (string or null)."
    )

    nvd_task = tinyfish_service.run_automation(
        source="NIST NVD",
        url=nvd_url,
        goal=nvd_goal,
        max_steps=20,
        max_duration_seconds=110,
    )
    kev_task = tinyfish_service.run_automation(
        source="CISA KEV",
        url=kev_url,
        goal=kev_goal,
        max_steps=25,
        max_duration_seconds=110,
    )
    epss_task = _fetch_epss(cve_id)

    nvd_res, kev_res, epss_tuple = await asyncio.gather(nvd_task, kev_task, epss_task)
    epss_score, epss_percentile, epss_url = epss_tuple

    errors: list[str] = []
    source_links: list[dict[str, str]] = []
    tinyfish_runs = [nvd_res.to_meta(), kev_res.to_meta()]

    nvd_data = nvd_res.data if nvd_res.ok and isinstance(nvd_res.data, dict) else {}
    kev_data = kev_res.data if kev_res.ok and isinstance(kev_res.data, dict) else {}
    nvd_available = nvd_res.ok and bool(nvd_data)
    kev_available = kev_res.ok and ("in_kev" in kev_data)

    # Fast official-feed fallback ONLY if TinyFish failed/timed out on a source
    if not nvd_available:
        fb_nvd = await _fetch_nvd_api_fallback(cve_id)
        if fb_nvd:
            nvd_data = fb_nvd
            nvd_available = True
            source_links.append({"source": "NIST NVD (API Fallback)", "url": nvd_url})
        else:
            errors.append(f"NIST NVD lookup failed: {nvd_res.error}")
    else:
        source_links.append({"source": "NIST NVD", "url": str(nvd_data.get("source_url") or nvd_url)})

    if not kev_available:
        fb_kev = await _fetch_cisa_kev_fallback(cve_id)
        if fb_kev is not None:
            kev_data = fb_kev
            kev_available = True
            source_links.append({"source": "CISA KEV (Feed Fallback)", "url": kev_url})
        else:
            errors.append(f"CISA KEV lookup failed: {kev_res.error}")
    else:
        source_links.append({"source": "CISA KEV", "url": kev_url})

    if epss_url:
        source_links.append({"source": "FIRST EPSS", "url": epss_url})

    for ref_url in _to_str_list(nvd_data.get("references"))[:5]:
        if ref_url.startswith("http"):
            source_links.append({"source": "Vendor / Reference", "url": ref_url})

    cvss_score = _parse_float(nvd_data.get("cvss_score"))
    description = str(nvd_data.get("description") or "").strip() or "Not available"
    severity = _normalize_severity(nvd_data.get("severity"), cvss_score)
    if severity == "Unknown":
        severity = "Not available"

    affected_products = _to_str_list(nvd_data.get("affected_products"))
    if kev_data.get("product") and kev_data.get("product") not in affected_products:
        vp = f"{kev_data.get('vendor_project', '')} {kev_data.get('product', '')}".strip()
        if vp:
            affected_products.append(vp)

    in_cisa_kev = bool(kev_data.get("in_kev"))
    exploitation_status = (
        f"Confirmed Exploited — Listed in CISA KEV (Added: {kev_data.get('date_added') or 'Unknown'}, Due: {kev_data.get('due_date') or 'Unknown'})"
        if in_cisa_kev
        else ("Not listed in CISA KEV" if kev_available else "Not available (CISA KEV check failed)")
    )

    published_date = str(nvd_data.get("published_date") or "Not available")
    last_modified_date = str(nvd_data.get("last_modified_date") or "Not available")

    # Also check stored threat_findings mentioning this CVE
    with get_conn() as conn:
        stored_matches = conn.execute(
            "SELECT title, source_name, source_url, exploitation_status FROM threat_findings WHERE cve_ids_json LIKE ? OR description LIKE ?",
            (f"%{cve_id}%", f"%{cve_id}%"),
        ).fetchall()
    confirmed_exploitation = in_cisa_kev or any(
        "confirm" in (r["exploitation_status"] or "").lower() or "active" in (r["exploitation_status"] or "").lower()
        for r in stored_matches
    )
    for r in stored_matches[:4]:
        if r["source_url"]:
            source_links.append({"source": f"Stored Finding ({r['source_name']})", "url": r["source_url"]})

    risk_assessment = score_cve(
        cvss_score=cvss_score,
        epss_score=epss_score,
        in_cisa_kev=in_cisa_kev,
        confirmed_exploitation=confirmed_exploitation,
        asset_exposure=asset_exposure,
        source_count=sum([1 if nvd_available else 0, 1 if kev_available else 0, 1 if epss_score is not None else 0]),
        has_description=description != "Not available",
    )

    recommendations: list[str] = []
    if in_cisa_kev:
        recommendations.append(
            f"URGENT: Apply vendor patches or mitigations immediately. {cve_id} is on the CISA KEV catalog"
            + (f" (Required action: {kev_data.get('required_action')})." if kev_data.get("required_action") else ".")
        )
    if cvss_score is not None and cvss_score >= 7.0:
        recommendations.append("Inventory all systems running affected software versions and prioritize remediation on internet-facing assets.")
    if affected_products:
        recommendations.append(f"Verify exposure against affected products: {', '.join(affected_products[:5])}.")
    recommendations.append("Review authentication, WAF, and EDR telemetry for anomalous exploitation indicators targeting affected endpoints.")
    if not nvd_res.ok:
        recommendations.append(f"Manual verification recommended on {nvd_url} because automated NVD retrieval encountered an error.")

    findings_payload = {
        "cve_id": cve_id,
        "description": description,
        "cvss_score": cvss_score,
        "cvss_vector": nvd_data.get("cvss_vector") or "Not available",
        "severity": severity,
        "affected_products": affected_products,
        "weaknesses": _to_str_list(nvd_data.get("weaknesses")),
        "exploitation_status": exploitation_status,
        "in_cisa_kev": in_cisa_kev,
        "kev_details": kev_data if kev_res.ok else {},
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "published_date": published_date,
        "last_modified_date": last_modified_date,
        "asset_exposure": asset_exposure,
    }

    correlations = correlate_target(
        investigation_id=inv_id,
        target=cve_id,
        target_type="cve",
        text_corpus=f"{cve_id} {description} {' '.join(affected_products)}",
        extracted_cves=[cve_id],
        extracted_tech=affected_products,
        primary_source_url=nvd_url,
    )

    classification = (
        "Actively Exploited Vulnerability"
        if in_cisa_kev or confirmed_exploitation
        else (f"{severity} Severity Vulnerability" if severity != "Not available" else "Unverified / Incomplete")
    )

    source_links = _dedup_links(source_links)
    report = await build_structured_report(
        investigation_id=inv_id,
        created_at=now,
        investigation_type="cve",
        target=cve_id,
        findings=findings_payload,
        risk_assessment=risk_assessment,
        classification=classification,
        correlations=correlations,
        recommendations=recommendations,
        source_links=source_links,
        errors=errors,
    )

    status = "completed" if not errors else ("partial" if nvd_available or kev_available else "failed")
    summary = report["executive_summary"]

    _save_investigation(
        inv_id=inv_id,
        investigation_type="cve",
        target=cve_id,
        status=status,
        risk_assessment=risk_assessment,
        classification=classification,
        summary=summary,
        findings=findings_payload,
        correlations=correlations,
        recommendations=recommendations,
        report=report,
        source_links=source_links,
        errors=errors,
        tinyfish_runs=tinyfish_runs,
        created_at=now,
    )

    log_activity("investigate_cve", cve_id, status, f"score={risk_assessment.get('score')}")
    return get_investigation_by_id(inv_id)


async def investigate_indicator(indicator: str, indicator_type: str) -> dict[str, Any]:
    """
    Investigates a domain, URL, or IP address safely via threat intelligence portals (OTX & URLhaus),
    never navigating directly to potentially malicious target URLs.
    """
    inv_id = _new_investigation_id()
    now = utc_now_iso()

    # Normalize indicator for OTX lookup
    lookup_host = indicator
    if indicator_type == "url":
        m = re.match(r"^https?://([^/:]+)", indicator, re.IGNORECASE)
        lookup_host = m.group(1) if m else indicator

    otx_kind = "IPv4" if indicator_type == "ip" and ":" not in indicator else ("IPv6" if indicator_type == "ip" else "domain")
    otx_url = f"https://otx.alienvault.com/indicator/{otx_kind}/{quote(lookup_host)}"
    urlhaus_url = f"https://urlhaus.abuse.ch/browse.php?search={quote(lookup_host)}"

    otx_goal = (
        f"Read the AlienVault OTX page {otx_url} for '{lookup_host}'. "
        "Do NOT visit the target domain itself. Extract ONLY observed facts on the page. Return JSON with keys: "
        "found (boolean), pulse_count (number), verdict (malicious/suspicious/clean/unknown), "
        "reputation_summary (string), threat_categories (array of strings), "
        "related_reports (array of objects with title, date, url), "
        "associated_cves (array of CVE IDs), mitre_techniques (array of Txxxx IDs), "
        "detection_evidence (array of strings)."
    )
    urlhaus_goal = (
        f"Read the pre-filtered URLhaus search results page {urlhaus_url} for '{lookup_host}'. "
        "Extract whether any malicious URLs, payloads, or botnet/malware tags appear in the results table. "
        "Return JSON with keys: listed (boolean), match_count (number), threat_types (array of strings), "
        "malware_tags (array of strings), evidence_entries (array of strings), source_url (string)."
    )

    otx_res, urlhaus_res = await asyncio.gather(
        tinyfish_service.run_automation(
            source="AlienVault OTX",
            url=otx_url,
            goal=otx_goal,
        ),
        tinyfish_service.run_automation(
            source="URLhaus",
            url=urlhaus_url,
            goal=urlhaus_goal,
        ),
    )

    errors: list[str] = []
    source_links: list[dict[str, str]] = []
    tinyfish_runs = [otx_res.to_meta(), urlhaus_res.to_meta()]

    otx_data = otx_res.data if otx_res.ok and isinstance(otx_res.data, dict) else {}
    urlhaus_data = urlhaus_res.data if urlhaus_res.ok and isinstance(urlhaus_res.data, dict) else {}

    if otx_res.ok:
        source_links.append({"source": "AlienVault OTX", "url": otx_url})
    else:
        errors.append(f"AlienVault OTX lookup failed: {otx_res.error}")

    if urlhaus_res.ok:
        source_links.append({"source": "URLhaus", "url": str(urlhaus_data.get("source_url") or urlhaus_url)})
    else:
        errors.append(f"URLhaus lookup failed: {urlhaus_res.error}")

    malicious_hits = 0
    suspicious_hits = 0
    clean_hits = 0
    detection_evidence: list[str] = []
    threat_categories: list[str] = []
    related_reports: list[dict[str, Any]] = []
    associated_cves: list[str] = []

    otx_verdict = str(otx_data.get("verdict") or "").lower()
    pulse_count = int(_parse_float(otx_data.get("pulse_count")) or 0)
    if otx_res.ok:
        if "malicious" in otx_verdict:
            malicious_hits += 1
        elif "suspicious" in otx_verdict or pulse_count > 0:
            suspicious_hits += 1
        elif "clean" in otx_verdict or "benign" in otx_verdict:
            clean_hits += 1

        detection_evidence.extend(_to_str_list(otx_data.get("detection_evidence")))
        threat_categories.extend(_to_str_list(otx_data.get("threat_categories")))
        associated_cves.extend(_to_str_list(otx_data.get("associated_cves")))
        for rep in otx_data.get("related_reports", []) if isinstance(otx_data.get("related_reports"), list) else []:
            if isinstance(rep, dict):
                related_reports.append(rep)
                if rep.get("url"):
                    source_links.append({"source": "OTX Pulse", "url": str(rep["url"])})
            elif isinstance(rep, str):
                related_reports.append({"title": rep, "url": otx_url})

    if urlhaus_res.ok:
        if urlhaus_data.get("listed") or int(_parse_float(urlhaus_data.get("match_count")) or 0) > 0:
            malicious_hits += 1
            threat_categories.extend(_to_str_list(urlhaus_data.get("threat_types")))
            threat_categories.extend(_to_str_list(urlhaus_data.get("malware_tags")))
            detection_evidence.extend(_to_str_list(urlhaus_data.get("evidence_entries")))
            related_reports.append(
                {
                    "title": f"URLhaus listing for {lookup_host}",
                    "url": str(urlhaus_data.get("source_url") or urlhaus_url),
                }
            )
        else:
            clean_hits += 1
            detection_evidence.append(f"URLhaus: No active malicious URL entries found for {lookup_host}.")

    # Cross-reference local stored threat_findings
    with get_conn() as conn:
        local_rows = conn.execute(
            "SELECT title, source_name, source_url, cve_ids_json FROM threat_findings WHERE description LIKE ? OR title LIKE ?",
            (f"%{lookup_host}%", f"%{lookup_host}%"),
        ).fetchall()
    for row in local_rows[:5]:
        suspicious_hits += 1
        related_reports.append({"title": f"{row['source_name']}: {row['title']}", "url": row["source_url"]})
        associated_cves.extend(json_loads_safe(row["cve_ids_json"], []))
        if row["source_url"]:
            source_links.append({"source": row["source_name"], "url": row["source_url"]})

    associated_cves = sorted({c.upper() for c in associated_cves if re.match(r"^CVE-\d{4}-\d{4,}$", c.upper())})
    threat_categories = sorted(set(threat_categories))

    risk_assessment, classification = score_indicator(
        indicator_type=indicator_type,
        malicious_hits=malicious_hits,
        suspicious_hits=suspicious_hits,
        clean_hits=clean_hits,
        report_count=len(related_reports),
        source_count=(1 if otx_res.ok else 0) + (1 if urlhaus_res.ok else 0),
        evidence_items=detection_evidence,
    )

    reputation_summary = str(otx_data.get("reputation_summary") or "").strip()
    if not reputation_summary:
        reputation_summary = f"Classification: {classification}. {len(related_reports)} threat report(s) retrieved across {len(source_links)} source reference(s)."

    recommendations: list[str] = []
    if classification == "Confirmed Malicious":
        recommendations.extend(
            [
                f"Block outbound/inbound traffic to {indicator} across DNS resolvers, web proxies, and perimeter firewalls.",
                f"Search SIEM, DNS query logs, and EDR telemetry for historical connections to {lookup_host}.",
                "Quarantine and triage any internal hosts observed communicating with this indicator.",
            ]
        )
    elif classification == "Suspicious":
        recommendations.extend(
            [
                f"Place {indicator} under heightened SIEM/DNS monitoring and inspect any associated user or host sessions.",
                "Verify business legitimacy and ownership before allowlisting or blocking.",
            ]
        )
    else:
        recommendations.extend(
            [
                f"No confirmed malicious evidence was observed for {indicator} in queried sources; treat unknown indicators with standard least-privilege egress monitoring.",
                "If this indicator appeared in a suspicious email or alert, corroborate with internal telemetry (email headers, sandbox detonation, WHOIS/registrar age).",
            ]
        )

    findings_payload = {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "reputation_summary": reputation_summary,
        "related_reports": related_reports,
        "associated_cves": associated_cves,
        "detection_evidence": detection_evidence,
        "threat_categories": threat_categories,
        "otx_pulse_count": pulse_count,
        "urlhaus_listed": bool(urlhaus_data.get("listed")) if urlhaus_res.ok else None,
    }

    corpus = f"{indicator} {reputation_summary} {' '.join(detection_evidence)} {' '.join(threat_categories)}"
    correlations = correlate_target(
        investigation_id=inv_id,
        target=indicator,
        target_type=indicator_type,
        text_corpus=corpus,
        extracted_cves=associated_cves,
        extracted_mitre=_to_str_list(otx_data.get("mitre_techniques")),
        primary_source_url=source_links[0]["url"] if source_links else "",
    )

    source_links = _dedup_links(source_links)
    report = await build_structured_report(
        investigation_id=inv_id,
        created_at=now,
        investigation_type=indicator_type,
        target=indicator,
        findings=findings_payload,
        risk_assessment=risk_assessment,
        classification=classification,
        correlations=correlations,
        recommendations=recommendations,
        source_links=source_links,
        errors=errors,
    )

    status = "completed" if not errors else ("partial" if otx_res.ok or urlhaus_res.ok else "failed")
    _save_investigation(
        inv_id=inv_id,
        investigation_type=indicator_type,
        target=indicator,
        status=status,
        risk_assessment=risk_assessment,
        classification=classification,
        summary=report["executive_summary"],
        findings=findings_payload,
        correlations=correlations,
        recommendations=recommendations,
        report=report,
        source_links=source_links,
        errors=errors,
        tinyfish_runs=tinyfish_runs,
        created_at=now,
    )

    log_activity(f"investigate_{indicator_type}", indicator, status, f"classification={classification}")
    return get_investigation_by_id(inv_id)


def _save_investigation(
    *,
    inv_id: str,
    investigation_type: str,
    target: str,
    status: str,
    risk_assessment: dict[str, Any],
    classification: str,
    summary: str,
    findings: dict[str, Any],
    correlations: list[dict[str, Any]],
    recommendations: list[str],
    report: dict[str, Any],
    source_links: list[dict[str, str]],
    errors: list[str],
    tinyfish_runs: list[dict[str, Any]],
    created_at: str,
) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO investigations (
                id, investigation_type, target, status, risk_score, risk_category,
                risk_incomplete, risk_reasons_json, confidence_score, classification,
                summary, findings_json, correlations_json, recommendations_json,
                report_json, source_links_json, errors_json, tinyfish_runs_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inv_id,
                investigation_type,
                target,
                status,
                risk_assessment.get("score"),
                risk_assessment.get("category", "Unknown"),
                1 if risk_assessment.get("incomplete") else 0,
                json.dumps(risk_assessment.get("reasons", [])),
                int(risk_assessment.get("confidence_score") or 0),
                classification,
                summary,
                json.dumps(findings),
                json.dumps(correlations),
                json.dumps(recommendations),
                json.dumps(report),
                json.dumps(source_links),
                json.dumps(errors),
                json.dumps(tinyfish_runs),
                created_at,
            ),
        )


def _row_to_investigation(row: Any) -> dict[str, Any]:
    findings = json_loads_safe(row["findings_json"], {})
    methodology = "cve_composite" if row["investigation_type"] == "cve" else "indicator_reputation"
    return {
        "id": row["id"],
        "investigation_type": row["investigation_type"],
        "target": row["target"],
        "status": row["status"],
        "risk_assessment": {
            "score": row["risk_score"],
            "category": row["risk_category"],
            "incomplete": bool(row["risk_incomplete"]),
            "confidence_score": row["confidence_score"],
            "methodology": methodology,
            "reasons": json_loads_safe(row["risk_reasons_json"], []),
        },
        "classification": row["classification"],
        "summary": row["summary"],
        "findings": findings,
        "correlations": json_loads_safe(row["correlations_json"], []),
        "recommendations": json_loads_safe(row["recommendations_json"], []),
        "report": json_loads_safe(row["report_json"], {}),
        "source_links": json_loads_safe(row["source_links_json"], []),
        "errors": json_loads_safe(row["errors_json"], []),
        "tinyfish_runs": json_loads_safe(row["tinyfish_runs_json"], []),
        "created_at": row["created_at"],
    }


def get_investigation_by_id(inv_id: str) -> Optional[dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    if not row:
        return None
    return _row_to_investigation(row)


def list_investigations(limit: int = 50) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM investigations ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_row_to_investigation(r) for r in rows]
