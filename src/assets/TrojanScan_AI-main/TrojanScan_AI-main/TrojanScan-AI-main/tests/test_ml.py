import json
import math

import pandas as pd
import pytest

from backend.ml_inference import ModelService, validate_features
from ml import train_model
from ml.feature_extraction import FEATURES

GOOD = {"file_size": 50000, "entropy": 5.1, "is_pe": 1, "num_sections": 5, "num_exec_sections": 1,
        "max_section_entropy": 6.0, "num_imports": 150, "num_exports": 2, "suspicious_string_count": 0,
        "url_ip_count": 1, "extension_mismatch": 0}


def test_model_loads_and_predicts(trained_model):
    svc = ModelService(*trained_model)
    st = svc.load()
    assert st["status"] == "ready" and st["synthetic_training_data"] and not st["reliable"]
    out = svc.predict(GOOD)
    assert out["applied"] and out["calibrated"] and out["latency_ms"] >= 0
    assert set(out["probabilities"]) == {"SAFE", "SUSPICIOUS", "MALICIOUS"}
    assert math.isclose(sum(out["probabilities"].values()), 1.0, abs_tol=1e-3)


def test_model_separates_synthetic_profiles(trained_model):
    svc = ModelService(*trained_model)
    bad = {**GOOD, "entropy": 7.9, "max_section_entropy": 7.9, "num_imports": 3, "num_exec_sections": 4,
           "suspicious_string_count": 12, "url_ip_count": 15, "extension_mismatch": 1}
    assert svc.predict(GOOD)["prediction"] == "SAFE"
    assert svc.predict(bad)["prediction"] == "MALICIOUS"


def test_missing_model_falls_back(tmp_path):
    svc = ModelService(str(tmp_path / "none.pkl"), str(tmp_path / "none.json"))
    out = svc.predict(GOOD)
    assert out["applied"] is False and out["status"] == "unavailable" and "train_model" in out["message"]


def test_tampered_model_refused(copy_model):
    model, card = copy_model
    with open(model, "ab") as fh:
        fh.write(b"tampered")
    st = ModelService(model, card).load()
    assert st["status"] == "integrity_failed"


def test_missing_card_refused(copy_model, tmp_path):
    st = ModelService(copy_model[0], str(tmp_path / "absent.json")).load()
    assert st["status"] == "integrity_failed"


def test_sklearn_version_mismatch_refused(copy_model):
    model, card = copy_model
    data = json.load(open(card))
    data["sklearn_version"] = "0.1.0"
    json.dump(data, open(card, "w"))
    assert ModelService(model, card).load()["status"] == "incompatible"


@pytest.mark.parametrize("bad", [
    {k: v for k, v in GOOD.items() if k != "entropy"}, {**GOOD, "entropy": float("nan")},
    {**GOOD, "num_imports": -1}, {**GOOD, "is_pe": True}, {**GOOD, "file_size": "big"},
])
def test_feature_schema_validation(bad):
    with pytest.raises(ValueError):
        validate_features(bad)


def test_invalid_features_not_predicted(trained_model):
    out = ModelService(*trained_model).predict({**GOOD, "entropy": float("inf")})
    assert out["applied"] is False and out["status"] == "invalid_input"


def test_model_card_contents(trained_model):
    card = json.load(open(trained_model[1]))
    m = card["metrics"]
    for key in ("accuracy", "macro_f1", "confusion_matrix", "malicious_vs_rest", "threat_vs_safe", "log_loss"):
        assert key in m
    assert {"false_positive_rate", "false_negative_rate"} <= set(m["malicious_vs_rest"])
    assert card["features"] == FEATURES and card["dataset"]["synthetic"] is True
    assert card["latency"]["single_p95_ms"] > 0
    assert card["split"]["train_rows"] + card["split"]["test_rows"] == card["dataset"]["rows_used"]


def test_cleaning_removes_duplicates_and_conflicts(tmp_path):
    df = pd.read_csv(train_model.DATASET).head(60)
    dup = df.iloc[[0]]
    conflict = df.iloc[[1]].copy()
    conflict["label"] = "SAFE" if conflict["label"].iloc[0] != "SAFE" else "MALICIOUS"
    bad = df.iloc[[2]].copy()
    bad["entropy"] = -1
    path = tmp_path / "d.csv"
    pd.concat([df, dup, conflict, bad]).to_csv(path, index=False)
    cleaned, stats = train_model.load_and_clean(str(path), pe_only=False)
    assert stats["duplicates_removed"] >= 1 and stats["label_conflicts_removed"] >= 2
    assert stats["invalid_rows_removed"] >= 1
    assert not cleaned.duplicated(subset=FEATURES).any()
