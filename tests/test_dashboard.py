import json
import time
from http.client import HTTPConnection
from threading import Thread

import pytest

from run_web_demo import DemoState, make_server


@pytest.fixture
def client(tmp_path):
    state = DemoState(tmp_path / "dashboard.sqlite3", run_seconds=0.20)
    with make_server(state, port=0) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()

        def request(path, data=None, *, origin=True):
            authority = f"127.0.0.1:{server.server_port}"
            conn = HTTPConnection(authority, timeout=5)
            try:
                headers = {"Origin": f"http://{authority}"} if origin else {}
                body = None if data is None else json.dumps(data)
                conn.request("GET" if data is None else "POST", path, body, headers)
                response = conn.getresponse()
                body = response.read()
                if response.getheader("Content-Type").startswith("application/json"):
                    body = json.loads(body)
                return response.status, body, response.getheader("Content-Disposition")
            finally:
                conn.close()

        try:
            yield request
        finally:
            server.shutdown()
            worker.join()


def finish_run(client):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status, run, _ = client("/api/status")
        assert status == 200 and run["phase"] != "failed"
        if run["phase"] == "complete":
            return run
        time.sleep(0.025)
    pytest.fail("Virtual CAN run did not finish")


def test_http_live_traffic_anomaly_incident_and_reports(client):
    status, html, _ = client("/")
    assert status == 200
    assert b"Vehicle Network" in html and b"Software Update Management" in html
    status, ready, _ = client("/api/status")
    assert status == 200 and len(ready["ecus"]) == 5 and ready["frames"] == 0
    assert client("/api/start", {}, origin=False)[0] == 403

    assert client("/api/start", {"scenario": "normal"})[0] == 200
    result = finish_run(client)
    assert result["frames"] > 0 and result["alertCount"] == 0 and result["fixtureFrames"] == 0
    assert all(ecu["frames"] for ecu in result["ecus"])
    assert client("/api/start", {"scenario": "anomaly"})[0] == 200
    result = finish_run(client)
    assert result["alertCount"] == 1 and result["fixtureFrames"] == 1
    assert result["alerts"][0]["type"] == "FUZZING"
    status, incidents, filename = client("/api/incidents/report?severity=HIGH&category=FUZZING")
    assert status == 200 and "autoshield-incidents.json" in filename
    incident, = incidents
    assert incident["threat"] == "T-02"
    assert client("/api/incidents/transition", {"id": incident["id"], "status": "UNDER_REVIEW"})[1][
        "status"
    ] == "UNDER_REVIEW"
    assert client("/api/incidents?status=DETECTED")[1] == []
    assert client("/api/incidents?bogus=filter")[0] == 400
    status, tara, _ = client("/api/tara")
    assert status == 200 and incident["threat"] in {row["threat_id"] for row in tara}


@pytest.mark.parametrize(("category", "threat"), [
    ("replay", "T-01"), ("fuzzing", "T-02"), ("spoofing", "T-03"), ("flooding", "T-04"),
])
def test_each_anomaly_category_runs_three_distinct_examples(client, category, threat):
    examples = set()
    traces = set()
    for _ in range(3):
        status, _, _ = client("/api/start", {"scenario": "anomaly", "category": category})
        assert status == 200
        result = finish_run(client)
        assert result["anomalyCategory"] == category
        assert result["alertTypes"][category.upper()] > 0
        examples.add(result["anomalyExample"])
        traces.add(tuple((frame["id"], frame["payload"], frame["extended"], frame["traceOffset"])
                         for frame in result["traffic"] if frame["fixture"]))
        _, incidents, _ = client(f"/api/incidents?category={category.upper()}")
        assert any(row["run_id"] == result["runId"] and row["threat"] == threat for row in incidents)
    assert len(examples) == len(traces) == 3


def test_default_dashboard_rotation_cycles_through_categories(client):
    status, html, _ = client("/")
    assert status == 200 and b'id="anomaly-category"' in html
    assert b'<option value="rotate">Rotate through all four</option>' in html
    assert client("/api/start", {"scenario": "anomaly", "category": "unknown"})[0] == 400
    results = []
    for category in ("replay", "spoofing", "flooding", "fuzzing", "replay"):
        status, _, _ = client("/api/start", {"scenario": "anomaly", "category": "rotate"})
        assert status == 200
        result = finish_run(client)
        assert result["anomalyCategory"] == category
        assert result["alertTypes"][category.upper()] > 0
        results.append(result["anomalyExample"])
    assert results[0] != results[-1]


def test_http_update_lifecycle_and_inventory_export(client):
    status, update, _ = client("/api/updates", {"ecu": "0x1A0", "scenario": "valid"})
    assert status == 201
    assert client("/api/updates/action", {"id": update["id"], "action": "install"})[0] == 409
    for action in ("verify", "approve", "install", "stage", "validate"):
        status, update, _ = client("/api/updates/action", {"id": update["id"], "action": action})
        assert status == 200
        if action == "install":
            assert client("/api/start", {"scenario": "normal"})[0] == 409
    assert update["state"] == "SUCCESS"
    status, report, filename = client("/api/updates/report")
    assert status == 200 and "autoshield-updates.json" in filename
    assert report["updates"][0]["checks"]["post_installation"]
    assert next(ecu for ecu in report["inventory"] if ecu["id"] == "0x1A0")["version"] == "1.0.1"
    assert client("/run_web_demo.py")[0] == 404
