import pytest

from backend.risk import assess, model_score

NO_INTEL = {"confirmed": False, "matches": []}
NO_MODEL = {"applied": False, "message": "unavailable."}


def ind(weight, severity="medium", category="Packing & obfuscation", code="x"):
    return {"code": code, "title": code, "category": category, "severity": severity, "weight": weight}


def model(mal, susp, reliable=False):
    probs = {"MALICIOUS": mal, "SUSPICIOUS": susp, "SAFE": round(1 - mal - susp, 4)}
    return {"applied": True, "probabilities": probs, "prediction": max(probs, key=probs.get), "reliable": reliable}


def run(indicators, m=NO_MODEL, intel=NO_INTEL, w=0.4, mode="pe"):
    return assess(indicators, m, intel, w, mode, {"pe_parsed": True, "pe_info": {"signature_present": False}})


def test_model_score_is_expected_severity():
    assert model_score(model(0.6, 0.2)) == pytest.approx(70.0)
    assert model_score(NO_MODEL) is None


def test_clean_file_without_model_is_likely_safe():
    r = run([])
    assert r["prediction"] == "SAFE" and r["risk_score"] == 0 and r["scores"]["method"] == "heuristic only"
    assert any("not applied" in x for x in r["reasons"])


def test_weighted_average_formula():
    r = run([ind(20, category="Download & execute", code="a"), ind(10, category="Persistence", code="b")], model(0.5, 0.2))
    expected = 0.6 * 30 + 0.4 * 60
    assert r["risk_score"] == pytest.approx(expected) and r["prediction"] == "SUSPICIOUS"


def test_high_severity_indicator_never_rated_safe():
    r = run([ind(25, "high", "Masquerading")], model(0.0, 0.0))
    assert r["prediction"] == "SUSPICIOUS" and r["risk_score"] == 30


def test_unreliable_model_alone_cannot_reach_malicious():
    r = run([ind(40, category="Process injection")], model(0.99, 0.01), w=0.9)
    assert r["scores"]["heuristic"] < 50
    assert r["prediction"] == "SUSPICIOUS" and r["risk_score"] < 70
    assert any("capped at Suspicious" in x for x in r["reasons"])


def test_reliable_model_counts_as_strong_evidence():
    r = run([ind(40, category="Process injection")], model(0.99, 0.01, reliable=True), w=0.9)
    assert r["prediction"] == "MALICIOUS"


def test_strong_heuristics_without_model_reach_malicious():
    inds = [ind(35, "critical", "Ransomware behaviour", "a"), ind(30, "high", "Defense evasion", "b"),
            ind(30, "high", "Download & execute", "c")]
    r = run(inds, mode="script")
    assert r["prediction"] == "MALICIOUS" and r["risk_score"] == 95


def test_confirmed_intel_forces_malicious():
    intel = {"confirmed": True, "matches": [{"source": "local blocklist", "confirmed": True}]}
    r = run([], model(0.0, 0.0), intel)
    assert r["prediction"] == "MALICIOUS" and r["risk_score"] >= 95 and r["assessment_confidence"] == "high"


def test_disagreement_lowers_confidence():
    r = run([], model(0.9, 0.05))
    assert r["assessment_confidence"] == "low"


def test_recommendations_and_limitations_present():
    r = run([], model(0.0, 0.0))
    assert r["recommendations"] and any("signature" in x for x in r["recommendations"])
    assert any("synthetic" in x for x in r["limitations"])
    assert any("does not guarantee" in x for x in r["limitations"])
