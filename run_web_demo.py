"""Serve the AutoShield software-only dashboard on the local loopback interface."""

import argparse
import csv
import json
import logging
import sqlite3
import time
import webbrowser
from collections import Counter, deque
from dataclasses import replace
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from itertools import cycle
from pathlib import Path
from threading import Lock, Thread, Timer
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from detector.ids_detector import CANBusIDS
from management.incidents import IncidentStore
from management.storage import Conflict, Database, ECUS
from management.updates import UpdateStore
from simulator.observations import EXAMPLES
from simulator.virtual_can_bus import build_vehicle_network

RUN_SECONDS = 16
SAMPLE_SECONDS = 0.5
PROJECT = Path(__file__).resolve().parent
WEB_ROOT = PROJECT / "web_demo"
DEFAULT_DB = PROJECT / "data" / "autoshield.sqlite3"
IDLE_PHASES = {"ready", "complete", "failed"}
logger = logging.getLogger(__name__)


class DemoRun:
    def __init__(self, incidents, duration, scenario="normal", *, category=None, example=None):
        self.lock = Lock()
        self.run_id = uuid4().hex
        self.incidents = incidents
        self.duration = duration
        self.scenario = scenario
        self.category = category
        self.example = example
        self.started_at = None
        self.finished_at = None
        self.error = None
        self.ids = CANBusIDS()
        self.frames = Counter()
        self.alert_types = Counter()
        self.trained_ids = set()
        self.alerts = deque(maxlen=8)
        self.traffic = deque(maxlen=8)
        self.history = []
        self.total_frames = 0
        self.fixture_frames = 0
        self.rate = 0

    def start(self):
        self.started_at = time.monotonic()
        Thread(target=self.run, daemon=True).start()

    def on_frame(self, frame, *, trace_offset=None):
        fixture = trace_offset is not None
        alerts = self.ids.analyze(frame, train=not fixture)
        if alerts:
            try:
                self.incidents.record(self.run_id, alerts)
            except sqlite3.Error:
                logger.exception("Recording IDS observations failed")
                with self.lock:
                    self.error = "An IDS observation could not be written to incident storage."
        with self.lock:
            if not fixture:
                self.frames[frame.arbitration_id] += 1
            self.total_frames += 1
            self.fixture_frames += fixture
            self.traffic.appendleft({
                "id": f"0x{frame.arbitration_id:03X}", "payload": frame.hex_data,
                "timestamp": frame.timestamp, "fixture": fixture, "traceOffset": trace_offset,
                "extended": frame.is_extended_id,
            })
            self.trained_ids = self.ids.stat_detector.trained_ids
            for alert in alerts:
                self.alert_types[alert.alert_type] += 1
                self.alerts.appendleft({
                    "id": alert.hex_id, "type": alert.alert_type, "severity": alert.severity,
                    "detector": alert.detector, "detail": alert.description,
                    "timestamp": alert.timestamp,
                })

    def run(self):
        bus = build_vehicle_network()
        bus.add_listener(self.on_frame)
        last_sample = self.started_at
        last_count = 0
        deadline = self.started_at + self.duration
        try:
            bus.start()
            while last_sample < deadline:
                target = min(deadline, last_sample + SAMPLE_SECONDS)
                time.sleep(max(0, target - time.monotonic()))
                now = time.monotonic()
                with self.lock:
                    self.rate = round((self.total_frames - last_count) / (now - last_sample))
                    self.history.append(self.rate)
                    last_count = self.total_frames
                last_sample = now
            bus.stop()
            if self.example:
                anchor = time.time()
                for record in self.example.records:
                    self.on_frame(replace(record, timestamp=anchor + record.timestamp),
                                  trace_offset=record.timestamp)
        except Exception:
            logger.exception("Virtual traffic run failed")
            with self.lock:
                self.error = "The virtual traffic run encountered an error."
        finally:
            try:
                bus.stop()
            finally:
                with self.lock:
                    self.finished_at = time.monotonic()

    def snapshot(self):
        with self.lock:
            if self.started_at is None:
                elapsed, phase = 0, "ready"
            elif self.finished_at is not None:
                elapsed = self.finished_at - self.started_at
                phase = "failed" if self.error else "complete"
            else:
                elapsed = time.monotonic() - self.started_at
                phase = "monitoring" if len(self.trained_ids) == len(ECUS) else "learning"
            return {
                "phase": phase, "scenario": self.scenario, "error": self.error,
                "anomalyCategory": self.category,
                "anomalyExample": self.example.title if self.example else None,
                "runId": self.run_id if self.started_at is not None else None,
                "elapsed": round(elapsed, 1), "duration": self.duration, "sampleSeconds": SAMPLE_SECONDS,
                "frames": self.total_frames, "rate": self.rate, "trained": len(self.trained_ids),
                "alertCount": sum(self.alert_types.values()), "alertTypes": dict(self.alert_types),
                "fixtureFrames": self.fixture_frames,
                "alerts": list(self.alerts), "traffic": list(self.traffic), "history": self.history.copy(),
                "ecus": [{**ecu, "frames": self.frames[int(ecu_id, 16)],
                          "trained": int(ecu_id, 16) in self.trained_ids}
                         for ecu_id, ecu in ECUS.items()],
            }


class DemoState:
    def __init__(self, db_path=DEFAULT_DB, run_seconds=RUN_SECONDS):
        self.lock = Lock()
        db = Database(db_path)
        self.incidents = IncidentStore(db)
        self.updates = UpdateStore(db)
        self.updates.recover_interrupted()
        self.duration = run_seconds
        self.current = DemoRun(self.incidents, self.duration)
        self.requested_category = None
        self.category_rotation = cycle(EXAMPLES)
        self.example_rotation = {category: cycle(examples) for category, examples in EXAMPLES.items()}

    def _snapshot(self):
        summary = self.current.snapshot()
        parked = summary["phase"] in IDLE_PHASES
        for ecu, item in zip(summary["ecus"], self.updates.inventory(parked=parked)):
            ecu["version"] = item["version"]
        return summary

    def snapshot(self):
        with self.lock:
            return self._snapshot()

    def start(self, scenario="normal", category=None):
        if scenario not in ("normal", "anomaly"):
            raise ValueError("Unknown traffic scenario.")
        if scenario == "anomaly":
            category = "fuzzing" if category is None else category
            if category != "rotate" and category not in EXAMPLES:
                raise ValueError("Unknown anomaly category.")
        elif category is not None:
            raise ValueError("Choose a category for an anomaly run.")
        with self.lock:
            active = self.current.snapshot()
            if active["phase"] not in IDLE_PHASES:
                if scenario != active["scenario"] or category != self.requested_category:
                    raise Conflict("Finish the current traffic run before starting another.")
                return self._snapshot()
            if self.updates.installing():
                raise Conflict("Finish software installation before starting traffic.")
            selected = next(self.category_rotation) if category == "rotate" else category
            example = next(self.example_rotation[selected]) if selected else None
            self.requested_category = category
            self.current = DemoRun(self.incidents, self.duration, scenario, category=selected, example=example)
            self.current.start()
            return self._snapshot()

    def advance_update(self, update_id, action):
        with self.lock:
            parked = self.current.snapshot()["phase"] in IDLE_PHASES
            return self.updates.advance(update_id, action, parked=parked)

    def update_report(self):
        with self.lock:
            parked = self.current.snapshot()["phase"] in IDLE_PHASES
            return self.updates.report(parked=parked)


class DemoHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, state, **kwargs):
        self.state = state
        super().__init__(*args, directory=str(WEB_ROOT), **kwargs)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def valid_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in {f"localhost:{port}", f"127.0.0.1:{port}"}

    def send_json(self, data, status=200, *, filename=None):
        body = json.dumps(data, ensure_ascii=False, indent=2 if filename else None).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.valid_host():
            self.send_error(403)
            return
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path == "/api/status":
                self.send_json(self.state.snapshot())
            elif path in {"/api/incidents", "/api/incidents/report"}:
                filters = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
                rows = self.state.incidents.list(**filters)
                filename = "autoshield-incidents.json" if path.endswith("/report") else None
                self.send_json(rows, filename=filename)
            elif path in {"/api/updates", "/api/updates/report"}:
                filename = "autoshield-updates.json" if path.endswith("/report") else None
                self.send_json(self.state.update_report(), filename=filename)
            elif path == "/api/tara":
                with (PROJECT / "docs" / "TARA.csv").open(encoding="utf-8", newline="") as source:
                    self.send_json(list(csv.DictReader(source)))
            elif path in {"/", "/index.html", "/styles.css", "/app.js"}:
                super().do_GET()
            else:
                self.send_error(404)
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
        except (OSError, sqlite3.Error):
            logger.exception("Dashboard read failed")
            self.send_json({"error": "The dashboard could not read local data."}, 500)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 4096:
            raise ValueError("Request body is too large.")
        body = json.loads(self.rfile.read(length)) if length else {}
        if not isinstance(body, dict):
            raise ValueError("Expected a JSON object.")
        return body

    def do_POST(self):
        if not self.valid_host() or self.headers.get("Origin") != f"http://{self.headers['Host']}":
            self.send_error(403)
            return
        path = urlsplit(self.path).path
        try:
            body = self.read_json()
            if any(not isinstance(value, str) for value in body.values()):
                raise ValueError("Request fields must be strings.")
            if path == "/api/start":
                self.send_json(self.state.start(body.get("scenario", "normal"), body.get("category")))
            elif path == "/api/incidents/transition":
                self.send_json(self.state.incidents.transition(body.get("id"), body.get("status"),
                                                               body.get("note", "")))
            elif path == "/api/updates":
                self.send_json(self.state.updates.create(body.get("ecu"), body.get("scenario")), 201)
            elif path == "/api/updates/action":
                self.send_json(self.state.advance_update(body.get("id"), body.get("action")))
            else:
                self.send_error(404)
        except KeyError as exc:
            self.send_json({"error": exc.args[0]}, 404)
        except Conflict as exc:
            self.send_json({"error": str(exc)}, 409)
        except (ValueError, TypeError) as exc:
            self.send_json({"error": str(exc)}, 400)
        except (OSError, sqlite3.Error):
            logger.exception("Dashboard action failed")
            self.send_json({"error": "The dashboard could not update local data."}, 500)

    def log_request(self, code="-", size="-"):
        if not self.path.startswith("/api/") or str(code) not in {"200", "201"}:
            super().log_request(code, size)


def make_server(state, port=8765):
    return ThreadingHTTPServer(("127.0.0.1", port), partial(DemoHandler, state=state))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="Local SQLite file")
    parser.add_argument("--open", action="store_true", help="Open the default browser")
    args = parser.parse_args()
    logging.getLogger("detector.ids_detector").setLevel(logging.ERROR)
    with make_server(DemoState(args.db), args.port) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"AutoShield dashboard: {url}", flush=True)
        print("Press Ctrl+C to stop.", flush=True)
        if args.open:
            opener = Timer(0.2, webbrowser.open, (url,))
            opener.daemon = True
            opener.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
