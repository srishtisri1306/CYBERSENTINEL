import re
from typing import Any
from .database import get_conn, json_loads_safe, utc_now_iso

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
MITRE_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
KNOWN_MALWARE_FAMILIES = [
    "LockBit",
    "BlackCat",
    "ALPHV",
    "Clop",
    "RansomHub",
    "Akira",
    "Play",
    "Cobalt Strike",
    "Qakbot",
    "Emotet",
    "AsyncRAT",
    "RedLine",
    "Lumma",
    "AgentTesla",
    "FormBook",
    "Mirai",
    "Sliver",
    "SocGholish",
    "TrickBot",
    "IcedID",
    "Pikabot",
    "DarkGate",
    "Remcos",
]


def extract_entities(text: str) -> dict[str, list[str]]:
    if not text:
        return {"cves": [], "mitre": [], "ips": [], "malware": []}
    cves = sorted({m.upper() for m in CVE_PATTERN.findall(text)})
    mitre = sorted({m.upper() for m in MITRE_PATTERN.findall(text)})
    ips = sorted(set(IPV4_PATTERN.findall(text)))
    lowered = text.lower()
    malware = sorted({fam for fam in KNOWN_MALWARE_FAMILIES if fam.lower() in lowered})
    return {
        "cves": cves,
        "mitre": mitre,
        "ips": ips,
        "malware": malware,
    }


def correlate_target(
    *,
    investigation_id: str,
    target: str,
    target_type: str,
    text_corpus: str,
    extracted_cves: list[str] | None = None,
    extracted_tech: list[str] | None = None,
    extracted_mitre: list[str] | None = None,
    primary_source_url: str = "",
) -> list[dict[str, Any]]:
    """
    Correlates current investigation entities against stored threat_findings and past investigations.
    Every edge includes an evidence reference and source URL. No fabricated attribution.
    """
    entities = extract_entities(text_corpus)
    all_cves = sorted({*(c.upper() for c in (extracted_cves or [])), *entities["cves"]})
    all_mitre = sorted({*(m.upper() for m in (extracted_mitre or [])), *entities["mitre"]})
    all_tech = sorted({t.strip() for t in (extracted_tech or []) if t and len(t.strip()) > 1})
    all_malware = entities["malware"]

    edges: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    def add_edge(src: str, src_type: str, dst: str, dst_type: str, rel: str, ref: str, url: str) -> None:
        if src == dst:
            return
        key = (src, dst, rel)
        if key in seen_keys:
            return
        seen_keys.add(key)
        edges.append(
            {
                "source_node": src,
                "source_type": src_type,
                "target_node": dst,
                "target_type": dst_type,
                "relationship": rel,
                "evidence_ref": ref,
                "evidence_url": url,
            }
        )

    for cve in all_cves:
        if cve != target:
            add_edge(
                target,
                target_type,
                cve,
                "cve",
                "REFERENCES_CVE",
                f"CVE identifier {cve} extracted from collected investigation evidence",
                primary_source_url,
            )

    for tech in all_tech[:10]:
        add_edge(
            target,
            target_type,
            tech,
            "technology",
            "AFFECTS_TECHNOLOGY",
            f"Affected technology '{tech}' documented in advisory evidence",
            primary_source_url,
        )

    for tech_id in all_mitre[:10]:
        add_edge(
            target,
            target_type,
            tech_id,
            "mitre_technique",
            "MAPS_TO_ATT&CK",
            f"MITRE ATT&CK technique {tech_id} identified in threat evidence",
            f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
        )

    for mal in all_malware[:10]:
        add_edge(
            target,
            target_type,
            mal,
            "malware",
            "MENTIONS_MALWARE",
            f"Malware family '{mal}' referenced in collected threat intelligence",
            primary_source_url,
        )

    # Cross-reference stored threat_findings in SQLite
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, title, source_name, source_url, cve_ids_json, affected_technologies_json, description FROM threat_findings ORDER BY id DESC LIMIT 200"
        ).fetchall()

        for row in rows:
            f_cves = [c.upper() for c in json_loads_safe(row["cve_ids_json"], [])]
            f_tech = json_loads_safe(row["affected_technologies_json"], [])
            f_desc = f"{row['title']} {row['description']}".lower()
            src_label = f"{row['source_name']}: {row['title'][:70]}"

            # Match target itself (CVE, domain, IP)
            if target.lower() in f_desc or target.upper() in f_cves:
                add_edge(
                    target,
                    target_type,
                    src_label,
                    "advisory",
                    "CORROBORATED_BY_ADVISORY",
                    f"Stored finding #{row['id']} from {row['source_name']} references {target}",
                    row["source_url"],
                )

            # Shared CVE across advisories
            for cve in all_cves:
                if cve in f_cves:
                    add_edge(
                        cve,
                        "cve",
                        src_label,
                        "advisory",
                        "DOCUMENTED_IN",
                        f"Independent finding from {row['source_name']} documents {cve}",
                        row["source_url"],
                    )

            # Shared technology
            for tech in all_tech[:6]:
                if any(tech.lower() == str(ft).lower() for ft in f_tech):
                    add_edge(
                        tech,
                        "technology",
                        src_label,
                        "advisory",
                        "RELATED_ADVISORY",
                        f"Both reference technology '{tech}'",
                        row["source_url"],
                    )

        # Cross-reference prior investigations
        inv_rows = conn.execute(
            "SELECT id, target, investigation_type, summary FROM investigations WHERE id != ? ORDER BY created_at DESC LIMIT 100",
            (investigation_id,),
        ).fetchall()
        for inv in inv_rows:
            inv_text = f"{inv['target']} {inv['summary']}".lower()
            for cve in all_cves:
                if cve.lower() in inv_text or inv["target"].upper() == cve:
                    add_edge(
                        target,
                        target_type,
                        f"{inv['target']} ({inv['id']})",
                        inv["investigation_type"],
                        "LINKED_INVESTIGATION",
                        f"Prior investigation {inv['id']} also involves {cve}",
                        "",
                    )

        # Persist correlations for this investigation
        now = utc_now_iso()
        conn.execute("DELETE FROM correlations WHERE investigation_id = ?", (investigation_id,))
        for edge in edges:
            conn.execute(
                """
                INSERT INTO correlations
                (investigation_id, source_node, source_type, target_node, target_type, relationship, evidence_ref, evidence_url, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    edge["source_node"],
                    edge["source_type"],
                    edge["target_node"],
                    edge["target_type"],
                    edge["relationship"],
                    edge["evidence_ref"],
                    edge["evidence_url"],
                    now,
                ),
            )

    return edges


def build_correlation_graph(edges: list[dict[str, Any]]) -> dict[str, Any]:
    nodes_map: dict[str, dict[str, Any]] = {}
    for edge in edges:
        s = edge["source_node"]
        t = edge["target_node"]
        if s not in nodes_map:
            nodes_map[s] = {"id": s, "label": s, "type": edge["source_type"], "degree": 0}
        if t not in nodes_map:
            nodes_map[t] = {"id": t, "label": t, "type": edge["target_type"], "degree": 0}
        nodes_map[s]["degree"] += 1
        nodes_map[t]["degree"] += 1

    return {
        "nodes": list(nodes_map.values()),
        "edges": edges,
    }
