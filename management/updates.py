"""Signed, text-only ECU packages and a persistent simulation of their lifecycle."""

import hashlib
import json
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from management.storage import ECUS, Conflict, utc

PROFILE = "autoshield-virtual-v1"
IMAGE_FILE = Path(__file__).with_name("firmware_demo.txt")
INITIAL_VERSION = "1.0.0"
CASES = {"valid", "corrupted", "unauthorized", "interrupted", "validation_failure",
         "invalid_signature", "incompatible"}
NEXT_ACTION = {"CREATED": "verify", "VERIFIED": "approve", "APPROVED": "install",
               "INSTALLING": "stage", "VALIDATING": "validate"}


def next_version(version):
    major, minor, patch = map(int, version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def image_for(model, version):
    return IMAGE_FILE.read_text(encoding="utf-8").format(model=model, version=version).encode("utf-8")


def digest(image):
    return hashlib.sha256(image).hexdigest()


def signed_bytes(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


class UpdateStore:
    def __init__(self, db):
        self.db = db
        with db.connect(write=True) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ecu_inventory (
                    id TEXT PRIMARY KEY, version TEXT NOT NULL, image BLOB NOT NULL,
                    installed_version TEXT NOT NULL, installed_image BLOB NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS updates (
                    id TEXT PRIMARY KEY, ecu_id TEXT NOT NULL REFERENCES ecu_inventory(id),
                    manifest TEXT NOT NULL, image BLOB NOT NULL, signature BLOB NOT NULL,
                    scenario TEXT NOT NULL, previous_version TEXT NOT NULL, state TEXT NOT NULL,
                    checks TEXT NOT NULL DEFAULT '{}', approved_by TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS update_history (
                    event_id INTEGER PRIMARY KEY, update_id TEXT NOT NULL REFERENCES updates(id),
                    timestamp TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS versions (
                    event_id INTEGER PRIMARY KEY, ecu_id TEXT NOT NULL REFERENCES ecu_inventory(id),
                    version TEXT NOT NULL, timestamp TEXT NOT NULL, update_id TEXT REFERENCES updates(id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS demo_signing_key (
                    id INTEGER PRIMARY KEY CHECK (id = 1), seed BLOB NOT NULL
                )
            """)
            key = conn.execute("SELECT seed FROM demo_signing_key WHERE id = 1").fetchone()
            if key is None:
                self._signer = Ed25519PrivateKey.generate()
                conn.execute("INSERT INTO demo_signing_key VALUES (1, ?)", (
                    self._signer.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
                ))
            else:
                self._signer = Ed25519PrivateKey.from_private_bytes(key["seed"])
            self._trusted_key = self._signer.public_key()
            for ecu_id, ecu in ECUS.items():
                image = image_for(ecu["model"], INITIAL_VERSION)
                added = conn.execute("INSERT OR IGNORE INTO ecu_inventory VALUES (?, ?, ?, ?, ?)",
                                     (ecu_id, INITIAL_VERSION, image, INITIAL_VERSION, image))
                if added.rowcount:
                    conn.execute("INSERT INTO versions(ecu_id, version, timestamp) VALUES (?, ?, ?)",
                                 (ecu_id, INITIAL_VERSION, utc()))

    def create(self, ecu_id, scenario):
        if not isinstance(ecu_id, str) or ecu_id not in ECUS:
            raise ValueError("Unknown virtual ECU.")
        if not isinstance(scenario, str) or scenario not in CASES:
            raise ValueError("Unknown update scenario.")
        with self.db.connect(write=True) as conn:
            current = self._ecu(conn, ecu_id)["version"]
            version = next_version(current)
            model = ECUS[ecu_id]["model"]
            package_id = f"PKG-{uuid4().hex}"
            image = image_for(model, version)
            manifest = {
                "package_id": package_id, "target_ecu": ecu_id, "version": version,
                "compatible_from": current, "platform": PROFILE,
                "model": model if scenario != "incompatible" else "other-virtual-model",
                "filename": "firmware_demo.txt", "sha256": digest(image),
            }
            signature = self._signer.sign(signed_bytes(manifest))
            if scenario == "invalid_signature":
                signature = Ed25519PrivateKey.generate().sign(signed_bytes(manifest))
            if scenario == "corrupted":
                image += b"Corrupted demonstration fixture\n"
            conn.execute("""
                INSERT INTO updates(id, ecu_id, manifest, image, signature, scenario, previous_version, state)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'CREATED')
            """, (package_id, ecu_id, json.dumps(manifest), image, signature, scenario, current))
            self._event(conn, package_id, "CREATED", "Text image and signed package manifest created.")
            return self._detail(conn, package_id)

    def _verify(self, row, ecu):
        manifest = json.loads(row["manifest"])
        signature_ok = True
        try:
            self._trusted_key.verify(row["signature"], signed_bytes(manifest))
        except InvalidSignature:
            signature_ok = False
        return {
            "integrity": digest(row["image"]) == manifest["sha256"],
            "authenticity": signature_ok,
            "target_compatibility": (
                manifest["package_id"] == row["id"]
                and manifest["target_ecu"] == ecu["id"]
                and manifest["model"] == ECUS[ecu["id"]]["model"]
                and manifest["platform"] == PROFILE
            ),
            "version_compatibility": (
                manifest["compatible_from"] == row["previous_version"] == ecu["version"]
                and manifest["version"] == next_version(ecu["version"])
            ),
        }

    def advance(self, update_id, action, *, parked=True):
        with self.db.connect(write=True) as conn:
            row = self._update(conn, update_id)
            state = row["state"]
            expected = NEXT_ACTION.get(state)
            if expected is None or expected != action:
                raise Conflict(f"Action {action} is unavailable in state {state}.")
            ecu = self._ecu(conn, row["ecu_id"])
            manifest = json.loads(row["manifest"])
            checks = json.loads(row["checks"])
            if state in {"CREATED", "VERIFIED", "APPROVED"}:
                checks.update(self._verify(row, ecu))
                failed = [key.replace("_", " ") for key, passed in checks.items() if not passed]
                if failed:
                    self._set_state(conn, update_id, "REJECTED", f"Failed checks: {', '.join(failed)}.")
                    return self._save_checks(conn, update_id, checks)

            if state == "CREATED":
                self._set_state(conn, update_id, "VERIFIED", "Integrity, signature, target and version verified.")
            elif state == "VERIFIED":
                checks["authorization"] = row["scenario"] != "unauthorized"
                if checks["authorization"]:
                    conn.execute("UPDATE updates SET approved_by = 'local operator' WHERE id = ?", (update_id,))
                    self._set_state(conn, update_id, "APPROVED", "Local operator approved this package.")
                else:
                    self._set_state(conn, update_id, "REJECTED", "The demonstration release policy denied authorization.")
            elif state == "APPROVED":
                if not parked:
                    raise Conflict("Wait for the traffic run to finish before installing.")
                if self._in_progress(conn):
                    raise Conflict("Finish the in-progress installation first.")
                if row["approved_by"] is None or checks.get("authorization") is not True:
                    raise Conflict("A recorded package authorization is required.")
                if ecu["installed_version"] != ecu["version"] or ecu["installed_image"] != ecu["image"]:
                    raise Conflict("The virtual ECU does not have a known-good installed image.")
                checks["preconditions"] = True
                self._set_state(conn, update_id, "INSTALLING", "Virtual vehicle parked and prior release retained.")
            elif state == "INSTALLING":
                if row["scenario"] == "interrupted":
                    conn.execute("UPDATE ecu_inventory SET installed_image = ? WHERE id = ?",
                                 (row["image"][:len(row["image"]) // 2], ecu["id"]))
                    self._recover(conn, row, "Simulated interruption while writing the text image.")
                else:
                    conn.execute("""
                        UPDATE ecu_inventory SET installed_version = ?, installed_image = ? WHERE id = ?
                    """, (manifest["version"], row["image"], ecu["id"]))
                    self._set_state(conn, update_id, "VALIDATING", "Candidate text image staged in the virtual ECU.")
            elif state == "VALIDATING":
                checks["post_installation"] = (
                    ecu["installed_version"] == manifest["version"]
                    and digest(ecu["installed_image"]) == manifest["sha256"]
                    and ecu["installed_image"] == image_for(ECUS[ecu["id"]]["model"], manifest["version"])
                    and row["scenario"] != "validation_failure"
                )
                if checks["post_installation"]:
                    conn.execute("""
                        UPDATE ecu_inventory SET version = installed_version, image = installed_image WHERE id = ?
                    """, (ecu["id"],))
                    conn.execute("""
                        INSERT INTO versions(ecu_id, version, timestamp, update_id) VALUES (?, ?, ?, ?)
                    """, (ecu["id"], manifest["version"], utc(), update_id))
                    self._set_state(conn, update_id, "SUCCESS", "Candidate passed the virtual ECU self-check.")
                else:
                    self._recover(conn, row, "Virtual ECU post-installation self-check failed.")
            return self._save_checks(conn, update_id, checks)

    def recover_interrupted(self):
        """Recover abandoned operations on startup of the single local server."""
        with self.db.connect(write=True) as conn:
            for row in self._in_progress(conn):
                self._recover(conn, row, "The simulator restarted during installation or validation.")

    def _recover(self, conn, row, reason):
        self._set_state(conn, row["id"], "RECOVERING", reason)
        conn.execute("UPDATE ecu_inventory SET installed_version = version, installed_image = image WHERE id = ?",
                     (row["ecu_id"],))
        version = self._ecu(conn, row["ecu_id"])["installed_version"]
        self._set_state(conn, row["id"], "ROLLED_BACK", f"Restored last validated release {version}.")

    @staticmethod
    def _in_progress(conn):
        return conn.execute("SELECT * FROM updates WHERE state IN ('INSTALLING', 'VALIDATING')").fetchall()

    def installing(self):
        with self.db.connect() as conn:
            return bool(self._in_progress(conn))

    @staticmethod
    def _event(conn, update_id, state, detail):
        conn.execute("""
            INSERT INTO update_history(update_id, timestamp, state, detail) VALUES (?, ?, ?, ?)
        """, (update_id, utc(), state, detail))

    def _set_state(self, conn, update_id, state, detail):
        conn.execute("UPDATE updates SET state = ? WHERE id = ?", (state, update_id))
        self._event(conn, update_id, state, detail)

    def _save_checks(self, conn, update_id, checks):
        conn.execute("UPDATE updates SET checks = ? WHERE id = ?", (json.dumps(checks), update_id))
        return self._detail(conn, update_id)

    @staticmethod
    def _ecu(conn, ecu_id):
        return conn.execute("SELECT * FROM ecu_inventory WHERE id = ?", (ecu_id,)).fetchone()

    @staticmethod
    def _update(conn, update_id):
        row = conn.execute("SELECT * FROM updates WHERE id = ?", (update_id,)).fetchone()
        if row is None:
            raise KeyError("Package not found.")
        return row

    def _detail(self, conn, update_id):
        row = dict(self._update(conn, update_id))
        row["package"] = json.loads(row.pop("manifest"))
        row["package"]["signature"] = row.pop("signature").hex()
        row["package"]["firmware"] = row.pop("image").decode("utf-8", errors="replace")
        row["checks"] = json.loads(row["checks"])
        row["next_action"] = NEXT_ACTION.get(row["state"])
        row["history"] = [dict(event) for event in conn.execute("""
            SELECT timestamp, state, detail FROM update_history WHERE update_id = ? ORDER BY event_id
        """, (update_id,))]
        return row

    def inventory(self, *, parked=True):
        with self.db.connect() as conn:
            return self._inventory(conn, parked)

    def _inventory(self, conn, parked):
        inventory = []
        idle = parked and not self._in_progress(conn)
        for ecu_id, ecu in ECUS.items():
            row = self._ecu(conn, ecu_id)
            known_good = row["installed_version"] == row["version"] and row["installed_image"] == row["image"]
            inventory.append({
                **ecu, "version": row["version"], "installed_version": row["installed_version"],
                "available_version": next_version(row["version"]), "eligible": idle and known_good,
                "version_history": [dict(item) for item in conn.execute("""
                    SELECT timestamp, version, update_id FROM versions WHERE ecu_id = ? ORDER BY event_id
                """, (ecu_id,))],
            })
        return inventory

    def report(self, *, parked=True):
        with self.db.connect() as conn:
            return {
                "inventory": self._inventory(conn, parked),
                "updates": [self._detail(conn, row["id"]) for row in conn.execute(
                    "SELECT id FROM updates ORDER BY rowid DESC"
                )],
            }
