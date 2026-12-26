"""Train and evaluate the TrojanScan-AI classifier (training only - inference lives in backend/ml_inference.py).

Run:  python ml/train_model.py                 (uses ml/dataset.csv + ml/dataset.meta.json)
      python ml/train_model.py --dataset my.csv --meta my.meta.json
      python ml/train_model.py --regenerate-synthetic

Pipeline: load -> clean (drop invalid rows, exact duplicates, label conflicts) -> PE-only filter ->
stratified 80/20 split (test set never touched during fitting) -> Random Forest (class-balanced) wrapped in
5-fold out-of-fold sigmoid calibration -> held-out metrics incl. FPR/FNR and latency -> model.pkl + model_card.json.

The bundled dataset.csv is SYNTHETIC demo data; see dataset.meta.json. Replace it with a real labelled dataset
(same columns + 'label') for meaningful results."""
import argparse
import hashlib
import json
import os
import platform
import sys
import time
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, brier_score_loss, classification_report, confusion_matrix,
                             f1_score, log_loss)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml.feature_extraction import FEATURES  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET, META = os.path.join(HERE, "dataset.csv"), os.path.join(HERE, "dataset.meta.json")
MODEL, CARD = os.path.join(HERE, "model.pkl"), os.path.join(HERE, "model_card.json")
LABELS = ["SAFE", "SUSPICIOUS", "MALICIOUS"]


def make_synthetic(n=600, seed=42):
    """Demo data: value ranges per class are illustrative, with deliberate overlap/noise."""
    rng = np.random.default_rng(seed)
    # (entropy, sec_entropy, exec_secs, imports, susp_strings, urls, mismatch_prob)
    prof = {"SAFE": ((3.5, 6.5), (4, 6.5), (1, 2), (30, 250), (0, 2), (0, 5), 0.02),
            "SUSPICIOUS": ((6.0, 7.4), (5.8, 7.4), (1, 3), (8, 80), (2, 7), (1, 10), 0.15),
            "MALICIOUS": ((6.9, 7.99), (6.9, 7.99), (2, 5), (0, 30), (5, 14), (3, 18), 0.4)}
    rows = []
    for label, (ent, sent, ex, imp, ss, url, mm) in prof.items():
        for _ in range(n):
            pe = int(rng.random() < 0.8)
            rows.append({"file_size": int(rng.lognormal(12.5, 1.2)), "entropy": rng.uniform(*ent),
                         "is_pe": pe, "num_sections": rng.integers(3, 9) * pe,
                         "num_exec_sections": rng.integers(ex[0], ex[1] + 1) * pe,
                         "max_section_entropy": rng.uniform(*sent) * pe,
                         "num_imports": rng.integers(imp[0], imp[1] + 1) * pe, "num_exports": rng.integers(0, 15) * pe,
                         "suspicious_string_count": rng.integers(ss[0], ss[1] + 1),
                         "url_ip_count": rng.integers(url[0], url[1] + 1),
                         "extension_mismatch": int(rng.random() < mm), "label": label})
    return pd.DataFrame(rows).sample(frac=1, random_state=seed).round(4)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_and_clean(path, pe_only=True):
    raw = pd.read_csv(path)
    missing = [c for c in FEATURES + ["label"] if c not in raw.columns]
    if missing:
        raise SystemExit(f"Dataset is missing columns: {missing}")
    df = raw[FEATURES + ["label"]].copy()
    df["label"] = df["label"].astype(str).str.strip().str.upper()
    df = df[df["label"].isin(LABELS)]
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    invalid = int(df[FEATURES].isna().any(axis=1).sum() + (df[FEATURES] < 0).any(axis=1).sum())
    df = df.dropna(subset=FEATURES)
    df = df[(df[FEATURES] >= 0).all(axis=1)]
    before = len(df)
    df = df.drop_duplicates(subset=FEATURES + ["label"])           # exact duplicates would leak across splits
    duplicates = before - len(df)
    conflict_mask = df.duplicated(subset=FEATURES, keep=False)       # identical features, different labels
    conflicts = int(conflict_mask.sum())
    df = df[~conflict_mask]
    if pe_only:
        df = df[df["is_pe"] == 1]
    stats = {"rows_raw": int(len(raw)), "invalid_rows_removed": invalid, "duplicates_removed": int(duplicates),
             "label_conflicts_removed": conflicts, "rows_used": int(len(df)), "pe_only": pe_only,
             "class_counts": {k: int(v) for k, v in df["label"].value_counts().items()}}
    return df.reset_index(drop=True), stats


def binary_rates(y_true, y_pred, positive):
    t = np.isin(y_true, positive)
    p = np.isin(y_pred, positive)
    tp, fn = int((t & p).sum()), int((t & ~p).sum())
    fp, tn = int((~t & p).sum()), int((~t & ~p).sum())
    return {"false_positive_rate": round(fp / max(fp + tn, 1), 4), "false_negative_rate": round(fn / max(fn + tp, 1), 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def measure_latency(model, X, n=200, seed=0):
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(X), size=min(n, len(X)))
    times = []
    for i in idx:
        row = X.iloc[[i]]
        t0 = time.perf_counter()
        model.predict_proba(row)
        times.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    model.predict_proba(X)
    batch = (time.perf_counter() - t0) * 1000
    times.sort()
    return {"single_mean_ms": round(float(np.mean(times)), 3), "single_p50_ms": round(times[len(times) // 2], 3),
            "single_p95_ms": round(times[int(len(times) * 0.95) - 1], 3),
            "batch_rows": int(len(X)), "batch_total_ms": round(batch, 3)}


def feature_importance(calibrated):
    imps = [getattr(c, "estimator", getattr(c, "base_estimator", None)).feature_importances_
            for c in calibrated.calibrated_classifiers_]
    mean = np.mean(imps, axis=0)
    return {f: round(float(v), 4) for f, v in sorted(zip(FEATURES, mean), key=lambda x: -x[1])}


def train(dataset=DATASET, meta=META, model_out=MODEL, card_out=CARD, n_estimators=200, seed=42, pe_only=True,
          quiet=False):
    log = (lambda *a: None) if quiet else print
    meta_info = {}
    if os.path.exists(meta):
        with open(meta, encoding="utf-8") as fh:
            meta_info = json.load(fh)
    df, data_stats = load_and_clean(dataset, pe_only)
    if df["label"].nunique() != 3 or df["label"].value_counts().min() < 10:
        raise SystemExit("Need at least 10 rows for each of SAFE, SUSPICIOUS and MALICIOUS after cleaning.")
    X, y = df[FEATURES], df["label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=seed, stratify=y)

    def make_rf():
        return RandomForestClassifier(n_estimators=n_estimators, min_samples_leaf=2, class_weight="balanced",
                                      random_state=seed, n_jobs=-1)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    cv_f1 = cross_val_score(make_rf(), Xtr, ytr, cv=cv, scoring="f1_macro")      # training split only
    # ensemble=False: calibrate on 5-fold out-of-fold predictions but keep ONE forest for inference (5x faster).
    clf = CalibratedClassifierCV(make_rf(), method="sigmoid", cv=5, ensemble=False)
    t0 = time.perf_counter()
    clf.fit(Xtr, ytr)
    fit_s = time.perf_counter() - t0
    for c in clf.calibrated_classifiers_:
        # Thread start-up dominates single-file predictions; one thread is ~10x faster at inference time.
        getattr(c, "estimator", getattr(c, "base_estimator", None)).n_jobs = 1

    pred = clf.predict(Xte)
    proba = clf.predict_proba(Xte)
    classes = list(clf.classes_)
    y_onehot = np.array([[1 if c == t else 0 for c in classes] for t in yte])
    report = classification_report(yte, pred, labels=LABELS, output_dict=True, zero_division=0)
    metrics = {
        "accuracy": round(accuracy_score(yte, pred), 4),
        "macro_f1": round(f1_score(yte, pred, average="macro"), 4),
        "weighted_f1": round(f1_score(yte, pred, average="weighted"), 4),
        "per_class": {c: {k: round(v, 4) for k, v in report[c].items()} for c in LABELS},
        "confusion_matrix": {"labels": LABELS, "matrix": confusion_matrix(yte, pred, labels=LABELS).tolist()},
        "malicious_vs_rest": binary_rates(yte.values, pred, ["MALICIOUS"]),
        "threat_vs_safe": binary_rates(yte.values, pred, ["MALICIOUS", "SUSPICIOUS"]),
        "log_loss": round(log_loss(yte, proba, labels=classes), 4),
        "brier_score": round(float(np.mean([brier_score_loss(y_onehot[:, i], proba[:, i])
                                            for i in range(len(classes))])), 4),
    }
    latency = measure_latency(clf, Xte)
    trained_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    data_sha = sha256_file(dataset)
    version = f"rf-cal-{datetime.now():%Y%m%d%H%M}-{data_sha[:8]}"

    bundle = {"model": clf, "features": FEATURES, "classes": classes, "version": version, "trained_at": trained_at}
    joblib.dump(bundle, model_out, compress=3)
    card = {
        "version": version, "trained_at": trained_at,
        "algorithm": f"RandomForestClassifier(n_estimators={n_estimators}, min_samples_leaf=2, class_weight='balanced')",
        "calibration": "CalibratedClassifierCV(method='sigmoid', cv=5, ensemble=False) fitted on the training "
                       "split only (sigmoid fitted on out-of-fold predictions)",
        "sklearn_version": sklearn.__version__, "python_version": platform.python_version(),
        "model_sha256": sha256_file(model_out), "features": FEATURES, "classes": classes,
        "dataset": {"file": os.path.basename(dataset), "sha256": data_sha,
                    "synthetic": bool(meta_info.get("synthetic", True)), "name": meta_info.get("name", "undocumented"),
                    "source": meta_info.get("source", "undocumented"), "description": meta_info.get("description", ""),
                    **data_stats},
        "split": {"method": "stratified train/test split after de-duplication", "test_size": 0.2, "seed": seed,
                  "train_rows": int(len(Xtr)), "test_rows": int(len(Xte))},
        "cross_validation": {"folds": 5, "metric": "macro F1 (training split)",
                             "mean": round(float(cv_f1.mean()), 4), "std": round(float(cv_f1.std()), 4)},
        "metrics": metrics, "latency": latency, "fit_seconds": round(fit_s, 2),
        "feature_importance": feature_importance(clf),
        "intended_use": "Assist analysts triaging Windows PE files before deployment in a lab. Not a certification "
                        "tool; never the sole basis for a malware decision.",
        "limitations": [
            "Trained on SYNTHETIC data - metrics describe the synthetic distribution, not real-world performance."
            if meta_info.get("synthetic", True) else "Performance outside the training distribution is unknown.",
            "Applies to Windows PE files only; scripts and text are assessed by heuristic rules alone.",
            "Static features cannot see runtime behaviour; packed benign software can look malicious.",
        ],
    }
    with open(card_out, "w", encoding="utf-8") as fh:
        json.dump(card, fh, indent=2)

    log(f"Dataset   : {data_stats['rows_used']} rows used ({data_stats['duplicates_removed']} duplicates, "
        f"{data_stats['label_conflicts_removed']} conflicts removed; synthetic={card['dataset']['synthetic']})")
    log(f"CV macroF1: {cv_f1.mean():.3f} +/- {cv_f1.std():.3f} (training split)")
    log(f"Test      : accuracy {metrics['accuracy']:.3f}  macro-F1 {metrics['macro_f1']:.3f}  "
        f"log-loss {metrics['log_loss']:.3f}")
    log(f"Malicious : FPR {metrics['malicious_vs_rest']['false_positive_rate']:.3f}  "
        f"FNR {metrics['malicious_vs_rest']['false_negative_rate']:.3f}")
    log(f"Threat/Safe FNR (threat predicted SAFE): {metrics['threat_vs_safe']['false_negative_rate']:.3f}")
    log("Confusion matrix (rows=true, cols=pred):", LABELS)
    for label, row in zip(LABELS, metrics["confusion_matrix"]["matrix"]):
        log(f"  {label:<11}{row}")
    log(f"Latency   : single-row mean {latency['single_mean_ms']} ms, p95 {latency['single_p95_ms']} ms")
    log(f"Saved     : {model_out}\n            {card_out}  (version {version})")
    return card


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dataset", default=DATASET)
    ap.add_argument("--meta", default=META)
    ap.add_argument("--model-out", default=MODEL)
    ap.add_argument("--card-out", default=CARD)
    ap.add_argument("--estimators", type=int, default=200)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--include-non-pe", action="store_true", help="also train on non-PE rows")
    ap.add_argument("--regenerate-synthetic", action="store_true", help="overwrite the dataset with synthetic data")
    args = ap.parse_args(argv)
    if args.regenerate_synthetic or not os.path.exists(args.dataset):
        make_synthetic().to_csv(args.dataset, index=False)
        print("Generated SYNTHETIC demo dataset ->", args.dataset)
    train(args.dataset, args.meta, args.model_out, args.card_out, args.estimators, args.seed, not args.include_non_pe)


if __name__ == "__main__":
    main()
