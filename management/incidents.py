"""Persist IDS observations and operator decisions for the local R155 exercise."""

from uuid import uuid4

from management.storage import ECUS, Conflict, utc

TRANSITIONS = {"DETECTED": "UNDER_REVIEW", "UNDER_REVIEW": "MITIGATED", "MITIGATED": "CLOSED"}
RESPONSES = {
    "REPLAY": ("T-01", "Compare cadence with the normal trace and review the repeated observations."),
    "FUZZING": ("T-02", "Review the recorded DLC or signal range against the virtual ECU profile."),
    "SPOOFING": ("T-03", "Compare the ID and message rate with the virtual inventory and expected schedule."),
    "FLOODING": ("T-04", "Inspect recent bus occupancy and return to normal simulation traffic."),
}
SEVERITY = {name: index for index, name in enumerate(("LOW", "MEDIUM", "HIGH", "CRITICAL"))}


class IncidentStore:
    def __init__(self, db):
        self.db = db
        with db.connect(write=True) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, timestamp TEXT NOT NULL,
                    last_seen TEXT NOT NULL, can_id TEXT NOT NULL, ecu TEXT NOT NULL,
                    category TEXT NOT NULL, severity TEXT NOT NULL, threat TEXT NOT NULL,
                    observations TEXT NOT NULL, latest_observation TEXT NOT NULL,
                    occurrences INTEGER NOT NULL, response TEXT NOT NULL, status TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS incident_history (
                    event_id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id),
                    timestamp TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS incidents_group ON incidents(run_id, can_id, category, status)
            """)

    def record(self, run_id, alerts):
        if not alerts:
            return
        with self.db.connect(write=True) as conn:
            for alert in alerts:
                ts = utc(alert.timestamp)
                threat, response = RESPONSES[alert.alert_type]
                can_id = alert.hex_id
                extended = alert.frame and alert.frame.is_extended_id
                ecu = "Virtual network / unidentified ECU"
                if can_id in ECUS and not extended:
                    ecu = ECUS[can_id]["name"]
                if extended:
                    can_id += " (extended)"
                observation = f"{alert.detector}: {alert.description}"
                if alert.frame:
                    observation += f" | data {alert.frame.hex_data or '(empty)'}"
                existing = conn.execute("""
                    SELECT id, severity FROM incidents WHERE run_id = ? AND can_id = ?
                    AND category = ? AND status IN ('DETECTED', 'UNDER_REVIEW')
                """, (run_id, can_id, alert.alert_type)).fetchone()
                if existing:
                    severity = max(alert.severity, existing["severity"], key=SEVERITY.__getitem__)
                    conn.execute("""
                        UPDATE incidents SET last_seen = ?, latest_observation = ?,
                        occurrences = occurrences + 1, severity = ? WHERE id = ?
                    """, (ts, observation, severity, existing["id"]))
                    continue
                incident_id = f"INC-{uuid4().hex}"
                conn.execute("""
                    INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'DETECTED')
                """, (incident_id, run_id, ts, ts, can_id, ecu, alert.alert_type, alert.severity,
                      threat, observation, observation, response))
                self._history(conn, incident_id, ts, "DETECTED", "Observation recorded by the IDS.")

    @staticmethod
    def _history(conn, incident_id, timestamp, status, note):
        conn.execute("""
            INSERT INTO incident_history(incident_id, timestamp, status, note) VALUES (?, ?, ?, ?)
        """, (incident_id, timestamp, status, note))

    def transition(self, incident_id, status, note=""):
        if not isinstance(note, str) or len(note) > 300:
            raise ValueError("Incident note must contain at most 300 characters.")
        with self.db.connect(write=True) as conn:
            row = conn.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise KeyError("Incident not found.")
            if status is None or TRANSITIONS.get(row["status"]) != status:
                raise Conflict(f"Cannot move an incident from {row['status']} to {status}.")
            conn.execute("UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id))
            self._history(conn, incident_id, utc(), status, note.strip() or {
                "UNDER_REVIEW": "Acknowledged by the local operator.",
                "MITIGATED": "Operator recorded a simulated defensive response.",
                "CLOSED": "Operator closed the review.",
            }[status])
            return self._list(conn, id=incident_id)[0]

    def list(self, **filters):
        with self.db.connect() as conn:
            return self._list(conn, **filters)

    @staticmethod
    def _list(conn, **filters):
        allowed = {"id", "status", "severity", "category"}
        if not filters.keys() <= allowed:
            raise ValueError("Unknown incident filter.")
        where = " AND ".join(f"{key} = ?" for key in filters) or "1"
        rows = [dict(row) for row in conn.execute(
            f"SELECT * FROM incidents WHERE {where} ORDER BY timestamp DESC, id", tuple(filters.values())
        )]
        for row in rows:
            row["history"] = [dict(event) for event in conn.execute("""
                SELECT timestamp, status, note FROM incident_history WHERE incident_id = ? ORDER BY event_id
            """, (row["id"],))]
        return rows
