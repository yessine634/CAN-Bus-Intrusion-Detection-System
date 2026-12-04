from collections import Counter
from dataclasses import replace
import struct

from detector.ids_detector import CANBusIDS, Observation
from simulator.can_frame import CANFrame
from simulator.ecu_nodes import make_vehicle_ecus
from simulator.observations import payload_anomaly


def test_legitimate_traffic_and_repeated_payloads():
    ids = CANBusIDS()
    models = make_vehicle_ecus()
    counts = Counter()
    for tick in range(1201):
        for ecu in models:
            if tick % (ecu.cycle_time_ms // 10) == 0:
                frame = replace(ecu.force_generate_frame(), timestamp=tick / 100)
                counts[frame.arbitration_id] += 1
                assert ids.analyze(frame) == []
    assert counts[0x4B0] == 121
    assert ids.stat_detector.trained_ids == set(counts)
    assert ids.detection_stats["frames_analyzed"] == sum(counts.values())


def test_identical_observations_at_normal_and_short_intervals():
    body = bytes.fromhex("00 0F 0F 00 00 00 00 00")
    ids = CANBusIDS()
    for index in range(15):
        assert ids.analyze(Observation(0x4B0, body, index / 10)) == []
    result = []
    for timestamp in (1.5, 1.52, 1.54):
        result.extend(ids.analyze(Observation(0x4B0, body, timestamp)))
    assert [alert.alert_type for alert in result] == ["REPLAY"]


def test_flags_and_simulator_source_do_not_change_detector_input():
    anomaly = payload_anomaly(10)
    original = CANFrame(anomaly.arbitration_id, anomaly.data, anomaly.timestamp)
    tagged = replace(original, is_injected=True, source_ecu="some simulator label")
    first, = CANBusIDS().analyze(original)
    second, = CANBusIDS().analyze(tagged)
    assert (first.alert_type, first.description, first.frame) == (
        second.alert_type, second.description, second.frame
    )
    assert first.alert_type == "FUZZING"
    assert not hasattr(first.frame, "is_injected")
    assert not hasattr(first.frame, "source_ecu")


def test_statistical_timing_and_decoded_payload_checks_are_active():
    ids = CANBusIDS()
    engine_data = struct.pack(">HBBBBB", 3200, 10, 65, 15, 1, 0)
    for index in range(102):
        assert ids.analyze(Observation(0x0C0, engine_data, index / 100)) == []
    assert 0x0C0 in ids.stat_detector.trained_ids
    changed = Observation(0x0C0, struct.pack(">HBBBBB", 4400, 10, 65, 15, 1, 0), 1.011)
    alerts = ids.analyze(changed)
    assert {(item.detector, item.alert_type) for item in alerts} == {
        ("Statistical", "FLOODING"), ("Statistical", "FUZZING")
    }


def test_payload_length_and_extended_id_are_checked():
    ids = CANBusIDS()
    short = ids.analyze(Observation(0x0C0, b"\0", 1))
    extended = ids.analyze(Observation(0x0C0, b"", 2, is_extended_id=True))
    assert short[0].alert_type == "FUZZING"
    assert "DLC" in short[0].description
    assert extended[0].alert_type == "SPOOFING"
    assert "extended" in extended[0].description


def test_known_id_rate_and_window_share_are_separate_checks():
    ids = CANBusIDS()
    types = set()
    for index in range(270):
        record = Observation(0x0C0, struct.pack(">HBBBBB", 3200 + index, 10, 65, 15, 1, 0), index / 500)
        alerts = ids.analyze(record)
        types.update(item.alert_type for item in alerts)
    assert {"SPOOFING", "FLOODING"} <= types
    assert all("100%" in item.description for item in ids.all_alerts if item.alert_type == "FLOODING")
