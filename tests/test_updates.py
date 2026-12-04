import pytest

from management.storage import Conflict, Database
from management.updates import UpdateStore, digest

TARGET = "0x0C0"


@pytest.fixture
def store(tmp_path):
    return UpdateStore(Database(tmp_path / "updates.sqlite3"))


def run_to_terminal(store, record):
    while record["next_action"]:
        record = store.advance(record["id"], record["next_action"])
    return record


def test_signed_update_verification_success_and_persistent_version_history(store):
    assert len(store.inventory()) == 5
    assert {entry["version"] for entry in store.inventory()} == {"1.0.0"}
    package = store.create(TARGET, "valid")
    assert package["package"]["sha256"] == digest(package["package"]["firmware"].encode())
    assert len(bytes.fromhex(package["package"]["signature"])) == 64
    reopened = UpdateStore(Database(store.db.path))
    result = run_to_terminal(reopened, package)
    assert result["state"] == "SUCCESS"
    assert all(result["checks"].values())
    assert [entry["state"] for entry in result["history"]] == [
        "CREATED", "VERIFIED", "APPROVED", "INSTALLING", "VALIDATING", "SUCCESS"
    ]
    inventory = UpdateStore(Database(store.db.path)).inventory()[0]
    assert [entry["version"] for entry in inventory["version_history"]] == ["1.0.0", "1.0.1"]
    assert inventory["version"] == inventory["installed_version"] == "1.0.1"
    assert inventory["available_version"] == "1.0.2"


@pytest.mark.parametrize(("case", "failed_check"), [
    ("corrupted", "integrity"),
    ("invalid_signature", "authenticity"),
    ("incompatible", "target_compatibility"),
    ("unauthorized", "authorization"),
])
def test_invalid_packages_are_rejected_with_specific_evidence(store, case, failed_check):
    result = run_to_terminal(store, store.create(TARGET, case))
    assert result["state"] == "REJECTED"
    assert {name for name, passed in result["checks"].items() if not passed} == {failed_check}
    inventory = store.inventory()[0]
    assert inventory["version"] == inventory["installed_version"] == "1.0.0"
    assert len(inventory["version_history"]) == 1


def test_preconditions_and_stale_approval(store):
    first = store.create(TARGET, "valid")
    second = store.create(TARGET, "valid")
    with pytest.raises(Conflict, match="unavailable"):
        store.advance(first["id"], "install")
    for record in (first, second):
        store.advance(record["id"], "verify")
        store.advance(record["id"], "approve")
    with pytest.raises(Conflict, match="traffic"):
        store.advance(first["id"], "install", parked=False)
    result = store.advance(first["id"], "install")
    assert result["state"] == "INSTALLING"
    with pytest.raises(Conflict, match="in-progress"):
        store.advance(second["id"], "install")
    assert run_to_terminal(store, result)["state"] == "SUCCESS"
    rejected = store.advance(second["id"], "install")
    assert rejected["state"] == "REJECTED"
    assert rejected["checks"]["version_compatibility"] is False


@pytest.mark.parametrize("case", ["interrupted", "validation_failure"])
def test_failed_update_restores_previous_image_and_version(store, case):
    assert run_to_terminal(store, store.create(TARGET, "valid"))["state"] == "SUCCESS"
    with store.db.connect() as conn:
        image_before = conn.execute("SELECT image FROM ecu_inventory WHERE id = ?", (TARGET,)).fetchone()[0]
    result = run_to_terminal(store, store.create(TARGET, case))
    assert [event["state"] for event in result["history"]][-2:] == ["RECOVERING", "ROLLED_BACK"]
    if case == "validation_failure":
        assert result["checks"]["post_installation"] is False
    inventory = store.inventory()[0]
    assert inventory["version"] == inventory["installed_version"] == "1.0.1"
    assert len(inventory["version_history"]) == 2
    with store.db.connect() as conn:
        installed = conn.execute("SELECT installed_image FROM ecu_inventory WHERE id = ?", (TARGET,)).fetchone()[0]
    assert installed == image_before


def test_restart_recovers_unvalidated_candidate(store):
    record = store.create(TARGET, "valid")
    for action in ("verify", "approve", "install", "stage"):
        store.advance(record["id"], action)
    assert store.inventory()[0]["installed_version"] == "1.0.1"
    restarted = UpdateStore(Database(store.db.path))
    restarted.recover_interrupted()
    restarted.recover_interrupted()
    result, = restarted.report()["updates"]
    assert result["state"] == "ROLLED_BACK"
    assert sum(entry["state"] == "RECOVERING" for entry in result["history"]) == 1
    assert restarted.inventory()[0]["installed_version"] == "1.0.0"
