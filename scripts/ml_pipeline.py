"""Reproducible research and ML pipeline for ContextLatch.

Inspects telemetry in SQLite, fits the experimental shadow anomaly detector,
evaluates statistical distributions, exports privacy-safe research datasets,
and reports formal data requirements.

Follows strict scientific integrity guidelines:
- Does NOT fabricate synthetic accuracy metrics or benchmark claims.
- Evaluates exclusively on recorded project session telemetry.
- Explicitly documents data gaps and requirements for enterprise production ML.
"""

import argparse
import csv
import json
import os
import sys
import time

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from sessionlock.storage import SQLiteSessionStore
from sessionlock.ml.features import FEATURE_NAMES
from sessionlock.ml.detector import SessionAnomalyDetector
from sessionlock.ml.dataset import TelemetryDataset, DataRequirements


def get_default_db_path():
    env_path = os.environ.get("SESSIONLOCK_DATABASE_PATH")
    if env_path:
        return env_path
    instance_dir = os.path.join(project_root, "instance")
    return os.path.join(instance_dir, "sessionlock.sqlite3")


def get_default_model_path():
    instance_dir = os.path.join(project_root, "instance")
    return os.path.join(instance_dir, "ml_model.json")


def cmd_status(store, model_path):
    summary = store.get_telemetry_summary()
    total = summary["total_observations"]
    print("=" * 65)
    print(" ContextLatch Research & ML Pipeline Status")
    print("=" * 65)
    print("Database: %s" % store.database_path)
    print("Total recorded telemetry observations: %d" % total)
    if total > 0:
        print("  - Allow decisions:    %d (%.1f%%)" % (summary["allow_count"], (summary["allow_count"] / total) * 100))
        print("  - Step-up decisions:  %d (%.1f%%)" % (summary["step_up_count"], (summary["step_up_count"] / total) * 100))
        print("  - Revoke decisions:   %d (%.1f%%)" % (summary["revoke_count"], (summary["revoke_count"] / total) * 100))
        if summary["earliest_timestamp"]:
            print("  - Telemetry window:   %s -> %s" % (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(summary["earliest_timestamp"])),
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(summary["latest_timestamp"]))
            ))
    print("\nModel Status:")
    if os.path.isfile(model_path):
        detector = SessionAnomalyDetector.load(model_path)
        print("  - Model file: %s" % model_path)
        print("  - Status:     %s" % detector.status)
        print("  - Trained on: %d real session samples" % detector.sample_count)
        if detector.trained_at:
            print("  - Trained at: %s" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(detector.trained_at)))
    else:
        print("  - Model file: None (not yet trained)")
        print("  - Status:     uninitialized")
        if total < 15:
            print("  - Note:       Requires at least 15 session observations to train (current: %d)." % total)
        else:
            print("  - Ready:      Run 'python scripts/ml_pipeline.py --train' to fit baseline distribution.")
    print("=" * 65)


def cmd_train(store, model_path):
    dataset = TelemetryDataset(store)
    vectors = dataset.load_feature_vectors(limit=5000)
    print("Extracting feature vectors from database...")
    print("Found %d recorded telemetry observations." % len(vectors))

    detector = SessionAnomalyDetector(min_training_samples=15)
    success = detector.fit(vectors, trained_at=time.time())

    if not success:
        print("\n[!] Training halted: Insufficient data.")
        print("    Current samples: %d (Minimum required: %d)." % (len(vectors), detector.min_training_samples))
        print("    Use the application or run test scripts (replay_lab.py, evaluate.py) to generate observations.")
        return False

    detector.save(model_path)
    print("\n[+] Model successfully fitted and saved to %s" % model_path)
    print("    Trained observations: %d" % detector.sample_count)
    print("    Feature dimensions:   %d" % len(detector.feature_names))
    print("    Feature means:")
    for name, mean, std in zip(detector.feature_names, detector.means, detector.stds):
        print("      * %-18s mean=%.4f  std=%.4f" % (name, mean, std))
    print("\n    The model operates in SHADOW / ADVISORY mode on the dashboard.")
    return True


def cmd_evaluate(store, model_path):
    if not os.path.isfile(model_path):
        print("[!] No trained model found at %s. Run --train first." % model_path)
        return

    detector = SessionAnomalyDetector.load(model_path)
    records = store.export_telemetry_records(limit=5000)
    if not records:
        print("[!] No telemetry records available in %s." % store.database_path)
        return

    dataset = TelemetryDataset(store)
    vectors = dataset.load_feature_vectors(limit=5000)

    allow_scores = []
    drift_scores = []

    for rec, vec in zip(records, vectors):
        score = detector.score(vec)
        if rec.get("decision") == "ALLOW":
            allow_scores.append(score)
        else:
            drift_scores.append(score)

    print("=" * 65)
    print(" ContextLatch Experimental Anomaly Detector Evaluation")
    print("=" * 65)
    print("Evaluated samples: %d (ALLOW: %d, DRIFT/STEP-UP/REVOKE: %d)" % (
        len(vectors), len(allow_scores), len(drift_scores)
    ))
    if allow_scores:
        avg_allow = sum(allow_scores) / len(allow_scores)
        print("  - Mean anomaly score on normal matching sessions: %.4f" % avg_allow)
    if drift_scores:
        avg_drift = sum(drift_scores) / len(drift_scores)
        print("  - Mean anomaly score on drifted sessions:          %.4f" % avg_drift)

    print("\n[Scientific Rigor Disclosure]")
    print("  * Results above reflect statistical dispersion across local prototype sessions.")
    print("  * NO accuracy or precision/recall claims are made because local evaluation")
    print("    lacks genuine in-the-wild attack distributions and fleet diversity.")
    print("  * Model serves as an explainable advisory signal alongside the deterministic policy.")
    print("=" * 65)


def cmd_export(store, output_file):
    records = store.export_telemetry_records(limit=10000)
    if not records:
        print("[!] No telemetry records available to export.")
        return

    keys = [
        "telemetry_id", "timestamp", "session_key", "account_key",
        "ip_hash", "ua_hash", "country", "asn", "tls_channel",
        "ip_changed", "ua_changed", "country_changed", "asn_changed",
        "tls_changed", "heuristic_score", "observed_score",
        "decision", "risk", "is_step_up", "is_verified_variation",
        "ml_anomaly_score"
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)

    print("[+] Successfully exported %d privacy-preserving telemetry rows to %s" % (len(records), output_file))


def cmd_requirements():
    spec = DataRequirements.get_specification()
    print("=" * 70)
    print(" ContextLatch Research & Production ML Data Requirements Manifesto")
    print("=" * 70)
    print("\n1. Current Prototype Data:")
    print("   Description:     %s" % spec["current_project_data"]["description"])
    print("   Storage Backend: %s" % spec["current_project_data"]["storage_backend"])
    print("   Known Gaps & Limitations:")
    for lim in spec["current_project_data"]["limitations"]:
        print("     - %s" % lim)

    print("\n2. Requirements for Production Supervised ML Verification:")
    print("   Volume:          %s" % spec["production_ml_requirements"]["sample_volume"])
    print("   Heterogeneity:")
    for item in spec["production_ml_requirements"]["heterogeneity"]:
        print("     * %s" % item)
    print("   Adversarial Ground Truth:")
    for item in spec["production_ml_requirements"]["adversarial_ground_truth"]:
        print("     * %s" % item)
    print("   Privacy & Ethical Safeguards:")
    for item in spec["production_ml_requirements"]["ethical_and_privacy_standards"]:
        print("     * %s" % item)
    print("=" * 70)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=get_default_db_path(), help="Path to SQLite database")
    parser.add_argument("--model", default=get_default_model_path(), help="Path to ML model JSON file")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--status", action="store_true", help="Display telemetry and model status")
    group.add_argument("--train", action="store_true", help="Train anomaly detector on recorded telemetry")
    group.add_argument("--evaluate", action="store_true", help="Evaluate model performance on recorded telemetry")
    group.add_argument("--export", metavar="CSV_FILE", help="Export recorded telemetry to CSV")
    group.add_argument("--requirements", action="store_true", help="Display formal data requirements specification")

    args = parser.parse_args()
    store = SQLiteSessionStore(args.db)

    if args.status:
        cmd_status(store, args.model)
    elif args.train:
        cmd_train(store, args.model)
    elif args.evaluate:
        cmd_evaluate(store, args.model)
    elif args.export:
        cmd_export(store, args.export)
    elif args.requirements:
        cmd_requirements()


if __name__ == "__main__":
    main()
