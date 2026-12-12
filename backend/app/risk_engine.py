from typing import Any, Optional


def categorize_score(score: Optional[int]) -> str:
    if score is None:
        return "Incomplete"
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 50:
        return "Medium"
    if score >= 25:
        return "Low"
    return "Informational"


def score_cve(
    *,
    cvss_score: Optional[float],
    epss_score: Optional[float],
    in_cisa_kev: bool,
    confirmed_exploitation: bool,
    asset_exposure: str = "unknown",
    source_count: int = 0,
    has_description: bool = False,
) -> dict[str, Any]:
    """
    Explainable CVE risk scoring (0-100).
    Explicitly separates CVSS technical severity from EPSS probability and confirmed exploitation.
    """
    reasons: list[dict[str, str]] = []

    if cvss_score is None and not in_cisa_kev and not has_description:
        return {
            "score": None,
            "category": "Incomplete",
            "incomplete": True,
            "confidence_score": 15 if source_count > 0 else 0,
            "methodology": "cve_composite",
            "reasons": [
                {
                    "factor": "Insufficient Evidence",
                    "impact": "N/A",
                    "detail": "Neither CVSS metrics, CISA KEV status, nor verified advisory details could be retrieved.",
                }
            ],
        }

    score = 0.0
    confidence = 30

    # 1. CVSS technical severity component (up to 40 pts; not treated as exploitation probability)
    if cvss_score is not None:
        cvss_clamped = max(0.0, min(10.0, float(cvss_score)))
        cvss_pts = (cvss_clamped / 10.0) * 40.0
        score += cvss_pts
        confidence += 25
        reasons.append(
            {
                "factor": f"CVSS Base Score ({cvss_clamped:.1f}/10)",
                "impact": f"+{round(cvss_pts)} pts",
                "detail": "Measures technical impact and exploitability preconditions (not exploitation probability).",
            }
        )
    else:
        reasons.append(
            {
                "factor": "CVSS Base Score Unavailable",
                "impact": "+0 pts",
                "detail": "No official CVSS score was extracted; score relies on other threat signals.",
            }
        )

    # 2. CISA KEV / Confirmed Exploitation (up to 30 pts)
    if in_cisa_kev:
        score += 28
        confidence += 25
        reasons.append(
            {
                "factor": "CISA KEV Listed",
                "impact": "+28 pts",
                "detail": "Vulnerability is cataloged in CISA Known Exploited Vulnerabilities (confirmed exploitation in the wild).",
            }
        )
    elif confirmed_exploitation:
        score += 22
        confidence += 15
        reasons.append(
            {
                "factor": "Confirmed Exploitation",
                "impact": "+22 pts",
                "detail": "Verified advisories document active exploitation or public exploit usage.",
            }
        )
    else:
        reasons.append(
            {
                "factor": "No KEV Listing Found",
                "impact": "+0 pts",
                "detail": "Not identified in CISA KEV during this check; absence is not proof against targeted exploitation.",
            }
        )

    # 3. EPSS probability component (up to 20 pts)
    if epss_score is not None:
        epss_clamped = max(0.0, min(1.0, float(epss_score)))
        # Non-linear emphasis: even 0.10 (10%) EPSS is elevated in practice
        if epss_clamped >= 0.5:
            epss_pts = 20.0
        elif epss_clamped >= 0.1:
            epss_pts = 12.0 + ((epss_clamped - 0.1) / 0.4) * 8.0
        else:
            epss_pts = (epss_clamped / 0.1) * 12.0
        score += epss_pts
        confidence += 10
        reasons.append(
            {
                "factor": f"EPSS Probability ({epss_clamped * 100:.2f}%)",
                "impact": f"+{round(epss_pts)} pts",
                "detail": "Estimated 30-day probability of exploitation activity in the wild.",
            }
        )
    else:
        reasons.append(
            {
                "factor": "EPSS Score Unavailable",
                "impact": "+0 pts",
                "detail": "EPSS probability could not be retrieved for this CVE.",
            }
        )

    # 4. Asset exposure modifier (up to +10 / -5)
    if asset_exposure == "internet_facing":
        score += 10
        reasons.append(
            {
                "factor": "Asset Exposure: Internet-Facing",
                "impact": "+10 pts",
                "detail": "User indicated affected asset is externally exposed, increasing attack surface.",
            }
        )
    elif asset_exposure == "internal":
        score += 3
        reasons.append(
            {
                "factor": "Asset Exposure: Internal Network",
                "impact": "+3 pts",
                "detail": "Internal exposure limits unauthenticated remote reachability compared to edge assets.",
            }
        )
    elif asset_exposure == "isolated":
        score -= 5
        reasons.append(
            {
                "factor": "Asset Exposure: Isolated",
                "impact": "-5 pts",
                "detail": "Network segmentation reduces immediate exploitation paths.",
            }
        )

    # 5. Evidence corroboration bonus
    if source_count >= 2:
        confidence += 10
        reasons.append(
            {
                "factor": f"Multi-Source Corroboration ({source_count} sources)",
                "impact": "Confidence boost",
                "detail": "Findings verified across independent intelligence sources.",
            }
        )

    final_score = max(0, min(100, round(score)))
    confidence = max(10, min(100, confidence))

    return {
        "score": final_score,
        "category": categorize_score(final_score),
        "incomplete": cvss_score is None and not in_cisa_kev,
        "confidence_score": confidence,
        "methodology": "cve_composite",
        "reasons": reasons,
    }


def score_indicator(
    *,
    indicator_type: str,
    malicious_hits: int,
    suspicious_hits: int,
    clean_hits: int,
    report_count: int,
    source_count: int,
    evidence_items: list[str],
) -> tuple[dict[str, Any], str]:
    """
    Separate non-CVSS risk scoring methodology for Domains, URLs, and IP addresses.
    Strictly distinguishes Confirmed Malicious, Suspicious, Clean, and Unknown.
    Never labels an indicator malicious merely because it is unknown.
    """
    reasons: list[dict[str, str]] = []

    if source_count == 0:
        return (
            {
                "score": None,
                "category": "Incomplete",
                "incomplete": True,
                "confidence_score": 0,
                "methodology": "indicator_reputation",
                "reasons": [
                    {
                        "factor": "No Accessible Reputation Data",
                        "impact": "N/A",
                        "detail": "External reputation sources failed or returned no extractable response.",
                    }
                ],
            },
            "Unknown / Insufficient Evidence",
        )

    if malicious_hits == 0 and suspicious_hits == 0 and clean_hits == 0 and report_count == 0:
        return (
            {
                "score": 15,
                "category": "Informational",
                "incomplete": True,
                "confidence_score": min(70, 25 + source_count * 15),
                "methodology": "indicator_reputation",
                "reasons": [
                    {
                        "factor": f"No Threat Listings Observed ({source_count} sources checked)",
                        "impact": "+15 pts baseline",
                        "detail": "Indicator was not found in queried threat feeds. Absence of evidence is classified as Unknown rather than Malicious or Guaranteed Clean.",
                    }
                ],
            },
            "Unknown / Not Observed in Threat Feeds",
        )

    score = 0
    confidence = 30 + min(30, source_count * 12)

    if malicious_hits > 0:
        pts = min(65, 45 + (malicious_hits - 1) * 15)
        score += pts
        confidence += 30
        reasons.append(
            {
                "factor": f"Confirmed Malicious Detections ({malicious_hits})",
                "impact": f"+{pts} pts",
                "detail": "Threat intelligence feeds explicitly document malicious hosting, malware distribution, C2, or phishing activity.",
            }
        )

    if suspicious_hits > 0:
        pts = min(35, 22 + (suspicious_hits - 1) * 8)
        score += pts
        confidence += 15
        reasons.append(
            {
                "factor": f"Suspicious Signals ({suspicious_hits})",
                "impact": f"+{pts} pts",
                "detail": "Indicator appears in suspicious pulses, anomalous associations, or unconfirmed threat discussions.",
            }
        )

    if report_count > 0:
        pts = min(20, report_count * 7)
        score += pts
        confidence += 10
        reasons.append(
            {
                "factor": f"Documented Threat Reports ({report_count})",
                "impact": f"+{pts} pts",
                "detail": f"Referenced in {report_count} retrieved threat intelligence report(s) or pulse entries.",
            }
        )

    if clean_hits > 0 and malicious_hits == 0 and suspicious_hits == 0:
        score = max(5, 12 - min(7, clean_hits * 3))
        confidence += 15
        reasons.append(
            {
                "factor": f"Clean / Benign Indicators ({clean_hits})",
                "impact": f"Score capped at {score}",
                "detail": "Queried sources report no malicious associations or identify the indicator as benign/legitimate.",
            }
        )

    if malicious_hits >= 1 and (report_count >= 1 or malicious_hits >= 2):
        classification = "Confirmed Malicious"
    elif malicious_hits >= 1:
        classification = "Confirmed Malicious"
    elif suspicious_hits >= 1 or report_count >= 1:
        classification = "Suspicious"
    elif clean_hits >= 1:
        classification = "Clean (No Known Threats Found)"
    else:
        classification = "Unknown / Insufficient Evidence"

    final_score = max(0, min(100, score))
    confidence = max(15, min(100, confidence))

    return (
        {
            "score": final_score,
            "category": categorize_score(final_score),
            "incomplete": False,
            "confidence_score": confidence,
            "methodology": "indicator_reputation",
            "reasons": reasons,
        },
        classification,
    )
