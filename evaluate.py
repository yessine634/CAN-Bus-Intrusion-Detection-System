"""Measure the IDS and update exercise on local synthetic observations and a fresh database."""

import argparse
import json
import logging
import random
import statistics
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from collections import Counter

from detector.ids_detector import CANBusIDS, Observation
from management.storage import Database
from management.updates import UpdateStore
from simulator.ecu_nodes import make_vehicle_ecus
from simulator.observations import payload_anomaly

ONSET = 12.5
EVALUATION_START = 12.0
EVALUATION_END = 14.0
TARGET = "0x0C0"


def normal_observations(seed):
    previous_random_state = random.getstate()
    random.seed(seed)
    try:
        models = make_vehicle_ecus()
        return [replace(model.force_generate_frame(), timestamp=tick / 100)
                for tick in range(int(EVALUATION_END * 100))
                for model in models if tick % (model.cycle_time_ms // 10) == 0]
    finally:
        random.setstate(previous_random_state)


def anomaly_observations(name, normal):
    """Return local observation records. This function has no bus interface."""
    if name == "normal":
        return []
    if name == "boundary payload":
        return [payload_anomaly(ONSET)]
    if name == "unexpected ID":
        return [Observation(0x700, b"", ONSET)]
    if name == "short cadence":
        engine = next(frame for frame in normal if frame.arbitration_id == 0x0C0 and frame.timestamp == ONSET)
        return [Observation(engine.arbitration_id, engine.data, ONSET + 0.001)]
    if name == "repeat burst":
        body = next(frame for frame in normal if frame.arbitration_id == 0x4B0 and frame.timestamp == ONSET)
        return [Observation(body.arbitration_id, body.data, ONSET + offset) for offset in (0.025, 0.050)]
    if name == "in-range replaced value":
        engine = next(frame for frame in normal if frame.arbitration_id == 0x0C0 and frame.timestamp == ONSET)
        normal.remove(engine)
        rpm = int.from_bytes(engine.data[:2], "big")
        alternate_rpm = (rpm + 40).to_bytes(2, "big")
        return [Observation(engine.arbitration_id, alternate_rpm + engine.data[2:], ONSET)]
    raise ValueError(name)


def evaluate_ids():
    # These scenario labels are defined in the evaluation harness before any
    # detector runs. The IDS only receives the frame fields.
    cases = [(f"normal seed {seed}", False, seed, "normal") for seed in range(8)]
    cases += [(name, True, seed, name) for seed, name in enumerate(
        ("boundary payload", "unexpected ID", "short cadence", "repeat burst", "in-range replaced value")
    )]
    counts = Counter(dict.fromkeys(("tp", "fp", "tn", "fn"), 0))
    measured = []
    latency_trace_ms = []
    latency_compute_us = []
    for label, expected, seed, variant in cases:
        ids = CANBusIDS()
        normal = normal_observations(seed)
        anomalies = anomaly_observations(variant, normal)
        anomaly_start = min((frame.timestamp for frame in anomalies), default=None)
        observations = sorted(normal + anomalies, key=lambda frame: frame.timestamp)
        first = None
        alert_count = 0
        processing_ns = 0
        for frame in observations:
            start = time.perf_counter_ns()
            alerts = ids.analyze(frame, train=frame.timestamp < EVALUATION_START)
            elapsed_ns = time.perf_counter_ns() - start
            if frame.timestamp < EVALUATION_START:
                continue
            if anomaly_start is not None and frame.timestamp >= anomaly_start:
                processing_ns += elapsed_ns
            alert_count += len(alerts)
            if alerts and first is None:
                first = frame.timestamp
                if anomaly_start is not None and first >= anomaly_start:
                    latency_trace_ms.append(round(1000 * (first - anomaly_start), 6))
                    latency_compute_us.append(processing_ns / 1000)
        detected = first is not None
        counts[("tp" if detected else "fn") if expected else ("fp" if detected else "tn")] += 1
        measured.append({"case": label, "expected_anomaly": expected, "flagged": detected,
                         "alerts": alert_count, "anomaly_onset_trace_s": anomaly_start, "first_alert_trace_s": first})

    tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
    return {
        "evaluation_unit": "one 2 s window following a 12 s normal warm-up",
        "confusion": dict(counts),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
        "trace_latency_ms": {"samples": latency_trace_ms, "median": statistics.median(latency_trace_ms) if latency_trace_ms else None,
                             "max": max(latency_trace_ms, default=None)},
        "measured_detector_processing_to_alert_us": {
            "samples": [round(value, 2) for value in latency_compute_us],
            "median": round(statistics.median(latency_compute_us), 2) if latency_compute_us else None,
            "max": round(max(latency_compute_us), 2) if latency_compute_us else None,
        },
        "episodes": measured,
    }


def evaluate_updates(path):
    store = UpdateStore(Database(path))
    cases = {
        "valid": "SUCCESS", "corrupted": "REJECTED", "invalid_signature": "REJECTED",
        "unauthorized": "REJECTED", "incompatible": "REJECTED",
        "interrupted": "ROLLED_BACK", "validation_failure": "ROLLED_BACK",
    }
    results = []
    for scenario, expected in cases.items():
        if scenario == "valid":
            # Every ECU receives an independently scoped signed update.
            targets = [entry["id"] for entry in store.inventory()]
        else:
            targets = [TARGET]
        for target in targets:
            before = next(entry for entry in store.inventory() if entry["id"] == target)["version"]
            record = store.create(target, scenario)
            while record["next_action"]:
                record = store.advance(record["id"], record["next_action"])
            inventory = next(entry for entry in store.inventory() if entry["id"] == target)
            results.append({
                "case": scenario, "target": target, "expected": expected, "observed": record["state"],
                "before": before, "validated": inventory["version"], "installed": inventory["installed_version"],
                "installed_attempted": any(event["state"] == "INSTALLING" for event in record["history"]),
                "post_installation_passed": record["checks"].get("post_installation") is True,
            })
    valid = [row for row in results if row["expected"] == "SUCCESS"]
    invalid = [row for row in results if row["expected"] == "REJECTED"]
    recoveries = [row for row in results if row["expected"] == "ROLLED_BACK"]
    installed = [row for row in results if row["installed_attempted"]]
    succeeded = sum(row["observed"] == "SUCCESS" and row["post_installation_passed"] for row in valid)
    rejected = sum(row["observed"] == "REJECTED" and not row["installed_attempted"] for row in invalid)
    recovered = sum(row["observed"] == "ROLLED_BACK" and row["before"] == row["installed"] == row["validated"]
                    for row in recoveries)
    return {
        "valid_update_success": [succeeded, len(valid)],
        "all_installation_success": [sum(row["observed"] == "SUCCESS" for row in installed), len(installed)],
        "invalid_package_rejection": [rejected, len(invalid)],
        "recovery_success": [recovered, len(recoveries)],
        "attempts": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Also save the JSON evidence to this file")
    args = parser.parse_args()
    logging.getLogger("detector.ids_detector").setLevel(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as directory:
        results = {"ids": evaluate_ids(), "updates": evaluate_updates(Path(directory) / "evaluation.sqlite3")}
    content = json.dumps(results, indent=2) + "\n"
    if args.output:
        args.output.write_text(content, encoding="utf-8")
    print(content, end="")


if __name__ == "__main__":
    main()
