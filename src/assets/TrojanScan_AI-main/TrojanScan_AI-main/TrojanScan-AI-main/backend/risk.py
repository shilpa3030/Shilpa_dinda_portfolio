"""Explainable risk assessment.

  heuristic score H (0-100)  = capped per-category sum of static indicator weights (see static_analysis.py)
  model score     M (0-100)  = 100 * (P(MALICIOUS) + 0.5 * P(SUSPICIOUS))   expected severity, SAFE=0
  final score     F          = (1 - w) * H + w * M    (w = MODEL_WEIGHT, default 0.4), or F = H without a model

A weighted average (not a sum) is used because the model and the rules look at overlapping evidence
(entropy, imports, strings); averaging two opinions about the same evidence cannot inflate the score.

Verdict bands: F < 30 Likely Safe, 30 <= F < 70 Suspicious, F >= 70 Likely Malicious, with three guard rules:
  1. Confirmed threat intelligence (hash match) sets F >= 95 -> Likely Malicious.
  2. Any high/critical indicator sets F >= 30, so strong evidence is never reported as Likely Safe.
  3. Likely Malicious requires strong evidence: H >= 50, confirmed intel, or a model flagged reliable
     (trained on real data) with M >= 80. Otherwise the verdict is capped at Suspicious."""
from backend.static_analysis import heuristic_score

SUSPICIOUS_AT, MALICIOUS_AT = 30.0, 70.0
VERDICT_LABELS = {"SAFE": "Likely Safe", "SUSPICIOUS": "Suspicious", "MALICIOUS": "Likely Malicious"}

RECOMMENDATIONS = {
    "SAFE": [
        "No significant indicators were found, but this does not prove the file is safe.",
        "Verify the vendor's digital signature and published SHA-256 hash before deployment.",
        "Test in an isolated staging environment that mirrors the OT network before installing on SCADA, HES, "
        "MDMS or billing hosts.",
        "Attach this report to the change-management record.",
    ],
    "SUSPICIOUS": [
        "Do not deploy to production systems until a qualified analyst has reviewed the indicators below.",
        "Ask the vendor to confirm the file hash and provenance through a verified channel.",
        "If deeper analysis is needed, detonate only in an isolated malware lab - never on operational networks.",
        "Check the SHA-256 against authorised threat-intelligence sources.",
    ],
    "MALICIOUS": [
        "Quarantine the file and do not run it on any connected system.",
        "Escalate to your security team and follow the incident-response procedure (e.g. report to CERT-In).",
        "Identify where the file came from and whether other hosts received it.",
        "Preserve this report and hash as evidence; obtain a clean copy from the vendor via a verified channel.",
    ],
}

BASE_LIMITATIONS = [
    "Static, indicator-based analysis: the file was never executed, so runtime behaviour was not observed.",
    "A clean result does not guarantee the file is safe; zero-day or well-obfuscated malware may show no indicators.",
    "A machine-learning prediction alone does not establish that a file is malicious.",
    "Laboratory analysis aid only - not a production certification of the software.",
]


def model_score(model):
    if not model.get("applied"):
        return None
    p = model["probabilities"]
    return round(100 * (p.get("MALICIOUS", 0) + 0.5 * p.get("SUSPICIOUS", 0)), 1)


def assess(indicators, model, intel, model_weight, mode, details):
    h, by_category = heuristic_score(indicators)
    m = model_score(model)
    reasons = []
    strong_ind = [i for i in indicators if i["severity"] in ("high", "critical")]
    scored = [i for i in indicators if i["weight"] > 0]

    if scored:
        top = sorted(by_category.items(), key=lambda kv: -kv[1])[:3]
        reasons.append(f"Static analysis: heuristic score {h:.0f}/100 from {len(scored)} weighted indicator(s); "
                       f"strongest categories: " + ", ".join(f"{c} ({v:.0f})" for c, v in top) + ".")
    else:
        reasons.append("Static analysis: no weighted indicators matched (heuristic score 0).")

    if m is None:
        final = h
        method = "heuristic only"
        reasons.append(f"ML model not applied: {model.get('message', 'unavailable')} Score is based on static "
                       f"indicators only.")
    else:
        final = (1 - model_weight) * h + model_weight * m
        method = f"{1 - model_weight:.1f} x heuristic + {model_weight:.1f} x model"
        p = model["probabilities"]
        note = " (demo model trained on synthetic data)" if not model.get("reliable") else ""
        reasons.append(f"ML model{note} predicts {model['prediction']} with calibrated probabilities "
                       f"MALICIOUS {p.get('MALICIOUS', 0):.2f}, SUSPICIOUS {p.get('SUSPICIOUS', 0):.2f}, "
                       f"SAFE {p.get('SAFE', 0):.2f} -> model score {m:.0f}/100.")
        reasons.append(f"Final score = {method} = {final:.1f}.")

    if intel.get("confirmed"):
        final = max(final, 95.0)
        src = ", ".join(sorted({x["source"] for x in intel.get("matches", []) if x.get("confirmed")}))
        reasons.append(f"Threat intelligence confirmed this hash as malicious ({src}); score raised to at least 95.")
    if strong_ind and final < SUSPICIOUS_AT:
        final = SUSPICIOUS_AT
        reasons.append(f"{len(strong_ind)} high/critical indicator(s) present, so the file cannot be rated "
                       f"Likely Safe; score raised to {SUSPICIOUS_AT:.0f}.")

    code = "SAFE" if final < SUSPICIOUS_AT else ("SUSPICIOUS" if final < MALICIOUS_AT else "MALICIOUS")
    strong = h >= 50 or intel.get("confirmed") or (m is not None and model.get("reliable") and m >= 80)
    if code == "MALICIOUS" and not strong:
        code, final = "SUSPICIOUS", min(final, MALICIOUS_AT - 0.1)
        reasons.append("Score reached the malicious band without strong independent evidence (heuristic score "
                       "below 50, no confirmed intelligence, no reliable model signal); verdict capped at Suspicious.")

    if intel.get("confirmed"):
        level = "high"
    elif m is None:
        level = "medium" if len(scored) >= 2 else "low"
    elif abs(h - m) <= 25:
        level = "high" if model.get("reliable") else "medium"
    else:
        level = "low"
        reasons.append(f"Model score ({m:.0f}) and heuristic score ({h:.0f}) disagree; treat the verdict with caution.")

    recs = list(RECOMMENDATIONS[code])
    pe_info = details.get("pe_info") or {}
    if mode == "pe" and details.get("pe_parsed") and not pe_info.get("signature_present") and code != "MALICIOUS":
        recs.append("The executable has no embedded Authenticode signature; request a signed build from the vendor.")
    if mode != "pe":
        recs.append("Scripts are assessed by rules only; review the script source manually before running it.")

    limitations = list(BASE_LIMITATIONS)
    if m is not None and not model.get("reliable"):
        limitations.append("The ML model was trained on synthetic demonstration data; its output is illustrative only.")
    if mode == "pe":
        limitations.append("Signature presence is reported but the certificate chain is not verified.")

    return {
        "prediction": code, "verdict": VERDICT_LABELS[code], "risk_score": round(final, 1),
        "assessment_confidence": level,
        "scores": {"final": round(final, 1), "heuristic": round(h, 1), "model": m, "model_weight": model_weight,
                   "method": method, "category_breakdown": by_category,
                   "thresholds": {"suspicious": SUSPICIOUS_AT, "malicious": MALICIOUS_AT}},
        "reasons": reasons, "recommendations": recs, "limitations": limitations,
    }


def summary_sentence(verdict, score, indicators, level):
    scored = [i["title"] for i in indicators if i["weight"] > 0][:4]
    found = ("Key indicators: " + "; ".join(scored) + ".") if scored else "No notable static indicators were found."
    return (f"Assessed as {verdict} (risk {score:.0f}/100, {level} assessment confidence). {found} "
            f"This is an evidence-based estimate, not proof of malicious or benign behaviour.")
