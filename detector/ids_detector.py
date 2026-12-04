"""Deterministic rules and statistical baselines for the virtual CAN bus."""

import logging
import statistics
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass

from simulator.can_frame import CANFrame
from simulator.ecu_nodes import make_vehicle_ecus

logger = logging.getLogger(__name__)
EXPECTED_CYCLES = {ecu.can_id: ecu.cycle_time_ms / 1000 for ecu in make_vehicle_ecus()}
EXPECTED_DLC = {0x0C0: 7, 0x1A0: 7, 0x2B0: 7, 0x1F0: 7, 0x4B0: 8}


@dataclass(frozen=True)
class Observation:
    """Detector input contains only observable fields."""

    arbitration_id: int
    data: bytes
    timestamp: float
    is_extended_id: bool = False

    @property
    def hex_data(self):
        return self.data.hex(" ").upper()


@dataclass
class Alert:
    timestamp: float
    alert_type: str
    severity: str
    can_id: int
    description: str
    frame: Observation | None = None
    detector: str = "unknown"

    @property
    def hex_id(self):
        return f"0x{self.can_id:03X}"

    def __str__(self):
        ts = time.strftime("%H:%M:%S", time.localtime(self.timestamp))
        return (f"[{ts}] {self.severity:<8} | {self.alert_type:<10} | "
                f"ID={self.hex_id} | {self.description}")


def report(detector, frame, category, severity, detail):
    alert = Alert(time.time(), category, severity, frame.arbitration_id,
                  detail, frame, detector.__class__.__name__.removesuffix("Detector"))
    detector.alerts.append(alert)
    logger.warning("%s", alert)
    return alert


class RuleBasedDetector:
    """Check rate, off-cadence duplicates, payload shape/range, ID and share."""

    BASELINE_RATES = {can_id: round(1 / cycle) for can_id, cycle in EXPECTED_CYCLES.items()}
    RATE_THRESHOLD = 2.5
    RATE_WINDOW = 1.0
    DUPLICATE_THRESHOLD = 3
    # Start, end, signed, minimum, maximum, signal name.
    SIGNAL_RANGES = {
        0x0C0: (0, 2, False, 0, 28000, "RPM"),
        0x1A0: (2, 4, False, 0, 12000, "vehicle speed"),
        0x2B0: (0, 2, True, -7800, 7800, "steering angle"),
        0x1F0: (0, 1, False, 0, 9, "gear"),
        0x4B0: (0, 1, False, 0, 15, "door flags"),
    }

    def __init__(self):
        self.alerts = []
        self._rates = defaultdict(lambda: deque(maxlen=1000))
        self._duplicate = {}
        self._seen_unknown = set()
        self._bus = deque(maxlen=200)
        self._bus_counts = Counter()

    def analyze(self, frame: Observation):
        new = []
        can_id = frame.arbitration_id
        now = frame.timestamp
        key = (can_id, frame.is_extended_id)
        cycle = None if frame.is_extended_id else EXPECTED_CYCLES.get(can_id)
        rate = self._rates[key]
        while rate and rate[0] <= now - self.RATE_WINDOW:
            rate.popleft()
        rate.append(now)

        if cycle is not None:
            baseline = self.BASELINE_RATES[can_id]
            if len(rate) > baseline * self.RATE_THRESHOLD:
                severity = "CRITICAL" if len(rate) > baseline * 5 else "HIGH"
                new.append(report(self, frame, "SPOOFING", severity,
                                  f"Rate {len(rate)}/s exceeds expected {baseline}/s"))

            previous, sampled_at, streak = self._duplicate.get(key, (None, now, 0))
            if frame.data == previous and 0 <= now - sampled_at <= cycle * 0.6:
                streak += 1
            else:
                streak = 1
            self._duplicate[key] = (frame.data, now, streak)
            if streak == self.DUPLICATE_THRESHOLD:
                new.append(report(self, frame, "REPLAY", "HIGH",
                                  f"{streak} consecutive identical payloads arrived ahead of cadence"))

            if len(frame.data) != EXPECTED_DLC[can_id]:
                new.append(report(self, frame, "FUZZING", "HIGH",
                                  f"Unexpected DLC {len(frame.data)}, expected {EXPECTED_DLC[can_id]}"))
            else:
                start, stop, signed, low, high, signal = self.SIGNAL_RANGES[can_id]
                raw = int.from_bytes(frame.data[start:stop], "big", signed=signed)
                if not low <= raw <= high:
                    new.append(report(self, frame, "FUZZING", "HIGH",
                                      f"{signal} raw value {raw} outside [{low}, {high}]"))
        elif key not in self._seen_unknown:
            self._seen_unknown.add(key)
            new.append(report(self, frame, "SPOOFING", "MEDIUM",
                              f"Unexpected {'extended' if frame.is_extended_id else 'standard'} CAN ID"))

        if len(self._bus) == self._bus.maxlen:
            oldest, _ = self._bus.popleft()
            self._bus_counts[oldest] -= 1
            if self._bus_counts[oldest] == 0:
                del self._bus_counts[oldest]
        self._bus.append((key, now))
        self._bus_counts[key] += 1
        if len(self._bus) >= 100:
            share = self._bus_counts[key] / len(self._bus)
            span = now - self._bus[0][1]
            above_model_rate = (cycle is None or
                                self._bus_counts[key] - 1 > 1.25 * span / cycle)
            if share > 0.40 and above_model_rate:
                new.append(report(self, frame, "FLOODING", "CRITICAL",
                                  f"ID accounts for {share:.0%} of the recent frame window"))
        return new


class StatisticalDetector:
    """Fit fixed mean and spread baselines on locally generated normal traffic."""

    TRAINING_FRAMES_NEEDED = 100
    Z_SCORE_THRESHOLD = 3.5
    TIMING_Z_THRESHOLD = 4.0
    # Start, end, signed, minimum spread, signal name. Floors allow expected
    # warm-up and motion that a short baseline cannot fully observe.
    SIGNALS = {
        0x0C0: ((0, 2, False, 100, "RPM"), (3, 4, False, 25, "coolant temperature")),
        0x1A0: ((0, 1, False, 75, "brake pressure"), (2, 4, False, 3500, "vehicle speed")),
        0x2B0: ((0, 2, True, 1200, "steering angle"),),
        0x1F0: ((1, 3, False, 1800, "output speed"),),
        0x4B0: (),
    }

    def __init__(self):
        self.alerts = []
        self._training = {}
        self._baselines = {}
        self._last_ts = {}

    @property
    def trained_ids(self):
        return set(self._baselines)

    def analyze(self, frame: Observation, *, train=True):
        can_id = frame.arbitration_id
        cycle = EXPECTED_CYCLES.get(can_id)
        if frame.is_extended_id or cycle is None or len(frame.data) != EXPECTED_DLC[can_id]:
            return []
        if can_id not in self._baselines and not train:
            return []
        previous = self._last_ts.get(can_id)
        self._last_ts[can_id] = frame.timestamp
        if previous is None:
            return []
        interval = frame.timestamp - previous
        values = [int.from_bytes(frame.data[start:stop], "big", signed=signed)
                  for start, stop, signed, _, _ in self.SIGNALS[can_id]]
        if can_id not in self._baselines:
            if not 0.7 * cycle <= interval <= 4 * cycle:
                return []
            samples = self._training.setdefault(can_id, [])
            samples.append([interval, *values])
            if len(samples) == self.TRAINING_FRAMES_NEEDED:
                floors = [0.15 * cycle, *(s[3] for s in self.SIGNALS[can_id])]
                self._baselines[can_id] = [
                    (statistics.mean(column), max(statistics.stdev(column), floor))
                    for column, floor in zip(zip(*samples), floors)
                ]
                del self._training[can_id]
            return []

        (timing_mean, timing_spread), *payload_stats = self._baselines[can_id]
        new = []
        timing_z = abs(interval - timing_mean) / timing_spread
        if 0 <= interval < 0.7 * cycle and timing_z > self.TIMING_Z_THRESHOLD:
            new.append(report(self, frame, "FLOODING", "HIGH",
                              f"Short inter-arrival interval {interval * 1000:.1f} ms (Z={timing_z:.1f})"))
        for value, (mean, spread), signal in zip(values, payload_stats, self.SIGNALS[can_id]):
            z = abs(value - mean) / spread
            if z > self.Z_SCORE_THRESHOLD:
                new.append(report(self, frame, "FUZZING", "HIGH",
                                  f"{signal[4]} differs from its baseline (Z={z:.1f})"))
                break
        return new


class CANBusIDS:
    """Passive detector entry point for live and recorded observations."""

    def __init__(self):
        self.rule_detector = RuleBasedDetector()
        self.stat_detector = StatisticalDetector()
        self.all_alerts = []
        self._frames_analyzed = 0
        self._start_time = time.monotonic()

    def analyze(self, frame: CANFrame | Observation, *, train=True):
        observation = Observation(frame.arbitration_id, frame.data, frame.timestamp, frame.is_extended_id)
        self._frames_analyzed += 1
        alerts = self.rule_detector.analyze(observation)
        alerts.extend(self.stat_detector.analyze(observation, train=train and not alerts))
        self.all_alerts.extend(alerts)
        return alerts

    @property
    def detection_stats(self):
        return {
            "frames_analyzed": self._frames_analyzed,
            "total_alerts": len(self.all_alerts),
            "alert_types": dict(Counter(alert.alert_type for alert in self.all_alerts)),
            "trained_ids": len(self.stat_detector.trained_ids),
            "uptime": time.monotonic() - self._start_time,
        }

    def print_report(self):
        stats = self.detection_stats
        print("\n  IDS DETECTION REPORT")
        print(f"  Frames analyzed : {stats['frames_analyzed']}")
        print(f"  Total alerts    : {stats['total_alerts']}")
        print(f"  Trained ECU IDs : {stats['trained_ids']}")
        print(f"  Uptime          : {stats['uptime']:.1f}s")
        for category, count in stats["alert_types"].items():
            print(f"    {category:<12} {count:>4}")
        for alert in self.all_alerts[-5:]:
            print(f"    {alert}")
