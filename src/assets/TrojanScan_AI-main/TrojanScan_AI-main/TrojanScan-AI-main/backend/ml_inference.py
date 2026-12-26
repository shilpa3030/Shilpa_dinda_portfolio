"""Production inference only (training lives in ml/train_model.py).

Safety rules:
  * joblib/pickle can execute code on load, so a model is loaded only when its SHA-256 matches the
    model card written by the training script, and only models you trained yourself should be deployed.
  * The stored feature list must equal ml.feature_extraction.FEATURES, and scikit-learn major.minor must
    match the training version; otherwise the model is not used and the heuristic engine runs alone.
  * Incoming features are validated (present, numeric, finite, non-negative) before prediction."""
import hashlib
import json
import math
import os
import threading
import time
import warnings

from ml.feature_extraction import FEATURES

EXPECTED_CLASSES = {"SAFE", "SUSPICIOUS", "MALICIOUS"}


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_features(features):
    row = []
    for name in FEATURES:
        if name not in features:
            raise ValueError(f"missing feature '{name}'")
        value = features[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"feature '{name}' is not numeric")
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"feature '{name}' is out of range")
        row.append(float(value))
    return row


class ModelService:
    def __init__(self, model_path, card_path):
        self.model_path, self.card_path = model_path, card_path
        self._lock = threading.Lock()
        self._bundle, self.card = None, {}
        self.status = {"status": "not_loaded", "message": "Model not loaded yet", "version": None, "reliable": False}

    def _fail(self, status, message):
        self._bundle = None
        self.status = {"status": status, "message": message, "version": self.card.get("version"), "reliable": False}
        return self.status

    def load(self, force=False):
        with self._lock:
            if self._bundle is not None and not force:
                return self.status
            self.card = {}
            if not os.path.exists(self.model_path):
                return self._fail("unavailable", "Model file not found. Run: python ml/train_model.py")
            if not os.path.exists(self.card_path):
                return self._fail("integrity_failed", "Model card missing; refusing to load an unverified model. "
                                                      "Retrain with: python ml/train_model.py")
            try:
                with open(self.card_path, encoding="utf-8") as fh:
                    self.card = json.load(fh)
            except (OSError, ValueError):
                return self._fail("integrity_failed", "Model card is unreadable")
            if self.card.get("model_sha256") != _sha256(self.model_path):
                return self._fail("integrity_failed", "Model file hash does not match the model card")
            import sklearn
            trained = str(self.card.get("sklearn_version", ""))
            if trained.split(".")[:2] != sklearn.__version__.split(".")[:2]:
                return self._fail("incompatible", f"Model trained with scikit-learn {trained or 'unknown'} but "
                                                  f"{sklearn.__version__} is installed. Retrain the model.")
            try:
                import joblib
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    bundle = joblib.load(self.model_path)
            except Exception as e:
                return self._fail("unavailable", f"Model could not be loaded ({type(e).__name__})")
            if not isinstance(bundle, dict) or bundle.get("features") != FEATURES \
                    or set(bundle.get("classes", [])) != EXPECTED_CLASSES or not hasattr(bundle.get("model"), "predict_proba"):
                return self._fail("incompatible", "Model bundle schema does not match the current feature extractor")
            self._bundle = bundle
            synthetic = bool(self.card.get("dataset", {}).get("synthetic", True))
            self.status = {
                "status": "ready", "version": bundle.get("version") or self.card.get("version"),
                "reliable": not synthetic, "synthetic_training_data": synthetic,
                "message": ("Demo model trained on SYNTHETIC data - treat its output as illustrative only."
                            if synthetic else "Model trained on a documented labelled dataset."),
            }
            return self.status

    def predict(self, features):
        """Return a model assessment dict. Never fabricates output: on any problem 'applied' is False."""
        status = self.load()
        base = {"applied": False, "status": status["status"], "version": status.get("version"),
                "reliable": status.get("reliable", False), "message": status["message"]}
        if status["status"] != "ready":
            return base
        try:
            row = validate_features(features)
        except ValueError as e:
            return {**base, "status": "invalid_input", "message": f"Feature validation failed: {e}"}
        import pandas as pd
        X = pd.DataFrame([row], columns=FEATURES)
        t0 = time.perf_counter()
        proba = self._bundle["model"].predict_proba(X)[0]
        latency = (time.perf_counter() - t0) * 1000
        probs = {c: round(float(p), 4) for c, p in zip(self._bundle["classes"], proba)}
        pred = max(probs, key=probs.get)
        return {**base, "applied": True, "prediction": pred, "probabilities": probs,
                "confidence": probs[pred], "calibrated": bool(self.card.get("calibration")),
                "latency_ms": round(latency, 2)}
