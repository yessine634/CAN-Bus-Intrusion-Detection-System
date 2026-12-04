"""Saved examples for the detector's offline observation feed."""

from dataclasses import dataclass

from detector.ids_detector import Observation


@dataclass(frozen=True)
class SavedExample:
    title: str
    records: tuple[Observation, ...]


def payload_anomaly(timestamp):
    """Represent the legacy boundary-value scenario as a single observed record."""
    return Observation(0x2B0, bytes.fromhex("7F FF 00 01 00 00 00"), timestamp)


def body_observation(offset, door, lock=15, window=15, light=0):
    return Observation(0x4B0, bytes((door, lock, window, light, 0, 0, 0, 0)), offset)


# Timestamps are offsets within the saved examples. Only the detector consumes
# these records. The example titles and categories stay in the dashboard.
EXAMPLES = {
    "replay": (
        SavedExample("Door status repeated", tuple(body_observation(offset, 1) for offset in (0, 0.052, 0.107))),
        SavedExample("Lock status repeated", tuple(body_observation(offset, 0, lock=10) for offset in (0, 0.056, 0.108))),
        SavedExample("Window status repeated", tuple(body_observation(offset, 0, window=7) for offset in (0, 0.054, 0.112))),
    ),
    "spoofing": (
        SavedExample("Unexpected ID 0x700", (Observation(0x700, bytes.fromhex("01 2A"), 0),)),
        SavedExample("Unexpected ID 0x715", (Observation(0x715, bytes.fromhex("03 19 08"), 0),)),
        SavedExample("Unexpected frame format", (Observation(0x0C0, bytes.fromhex("0A 17"), 0, is_extended_id=True),)),
    ),
    "flooding": (
        SavedExample("Door updates dominate the capture", tuple(
            body_observation(index * 0.050, door) for index, door in enumerate((1, 3, 2, 0) * 27)
        )),
        SavedExample("Lock updates dominate the capture", tuple(
            body_observation(index * 0.047, 0, lock=lock) for index, lock in enumerate((10, 14, 6, 15) * 27)
        )),
        SavedExample("Light updates dominate the capture", tuple(
            body_observation(index * 0.055, 0, light=light) for index, light in enumerate((3, 2, 1, 0) * 27)
        )),
    ),
    "fuzzing": (
        SavedExample("Steering angle out of range", (payload_anomaly(0),)),
        SavedExample("Engine RPM out of range", (Observation(0x0C0, bytes.fromhex("75 30 0A 41 0F 01 00"), 0),)),
        SavedExample("Brake speed out of range", (Observation(0x1A0, bytes.fromhex("20 00 42 68 01 00 00"), 0),)),
    ),
}
