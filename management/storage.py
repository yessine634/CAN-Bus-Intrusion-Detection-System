"""SQLite connections and the inventory shared by the two management services."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from simulator.ecu_nodes import make_vehicle_ecus

ECUS = {
    f"0x{ecu.can_id:03X}": {"id": f"0x{ecu.can_id:03X}", "name": name,
                            "cycle": ecu.cycle_time_ms, "model": ecu.name}
    for ecu, name in zip(make_vehicle_ecus(),
                         ("Engine ECU", "Brake ECU", "Steering ECU",
                          "Transmission ECU", "Body Control ECU"))
}


def utc(timestamp=None):
    moment = datetime.now(timezone.utc) if timestamp is None else datetime.fromtimestamp(timestamp, timezone.utc)
    return moment.isoformat(timespec="milliseconds")


class Conflict(ValueError):
    """An action conflicts with the current simulation state."""


class Database:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self, *, write=False):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with connection:
                yield connection
        finally:
            connection.close()
