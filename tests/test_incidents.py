import pytest

from detector.ids_detector import CANBusIDS
from management.incidents import IncidentStore
from management.storage import Conflict, Database
from simulator.observations import payload_anomaly


def test_incident_creation_correlation_filtering_and_lifecycle(tmp_path):
    db = Database(tmp_path / "events.sqlite3")
    store = IncidentStore(db)
    alerts = CANBusIDS().analyze(payload_anomaly(1))
    store.record("run-1", alerts)
    store.record("run-1", alerts)
    incident, = store.list(severity="HIGH", category="FUZZING")
    assert incident["ecu"] == "Steering ECU"
    assert incident["threat"] == "T-02"
    assert "steering angle" in incident["observations"]
    assert incident["response"]
    assert incident["occurrences"] == 2
    assert incident["status"] == "DETECTED"
    with pytest.raises(Conflict):
        store.transition(incident["id"], "CLOSED")

    for status in ("UNDER_REVIEW", "MITIGATED", "CLOSED"):
        changed = store.transition(incident["id"], status, f"Test decision {status}")
        assert changed["status"] == status

    reopened = IncidentStore(Database(db.path))
    persisted, = reopened.list(status="CLOSED")
    assert [event["status"] for event in persisted["history"]] == [
        "DETECTED", "UNDER_REVIEW", "MITIGATED", "CLOSED"
    ]
    assert persisted["history"][1]["note"] == "Test decision UNDER_REVIEW"
    assert reopened.list(status="DETECTED") == []
    reopened.record("run-1", alerts)
    assert len(reopened.list()) == 2


def test_incident_with_unidentified_controller_uses_network_scope(tmp_path):
    from detector.ids_detector import Observation

    store = IncidentStore(Database(tmp_path / "events.sqlite3"))
    store.record("run-2", CANBusIDS().analyze(Observation(0x700, b"", 1)))
    row, = store.list()
    assert row["ecu"] == "Virtual network / unidentified ECU"
    assert row["threat"] == "T-03"
