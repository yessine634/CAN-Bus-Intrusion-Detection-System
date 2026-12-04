# Validation report

Measured on Windows with CPython 3.13.9, Pytest 9.2.0, cryptography 51.0.1 and Rich 15.0.0. The simulation used only the existing Python models and local software interfaces.

## Original baseline

The original web backend's `DemoState.start()` ran its full 16-second default traffic simulation before code changes. All five virtual ECUs emitted traffic and all five IDS baselines reached their training target. The ECU frame counts were 1,344 engine, 1,343 brake, 1,348 steering, 730 transmission and 157 body-control frames. The ending sample rate was 312 frames/s. The web dashboard could show live traffic and alerts, and its original example preview also contained hardcoded results.

The baseline run had 2,197 alerts across 4,922 normal frames. There were 160 repetition, 51 flooding and 1,986 payload alerts. The source review found lifetime duplicate counts with incomplete eviction, a bus-share denominator inconsistent with the numerator, and byte-level baselines that flagged routine coolant warm-up. One alert claimed an ID had a 500% traffic share. The original DOCX also attributed mandatory-looking CVSS, functional safety classifications and general detection performance to the prototype. The corrected TARA supersedes those claims. [Revised risk assessment](ISO21434.md) · [Original source artifact](AutoShield_CAN_IDS_TARA.docx)

## Full-length runtime checks

| Backend run | Observed frames | Trained ECUs | IDS alerts | Incident records |
| --- | ---: | ---: | ---: | ---: |
| Original normal traffic | 4,922 | 5 | 2,197 | Incident storage unavailable in original |
| Revised normal traffic | 5,028 | 5 | 0 | 0 |
| Revised anomaly demonstration | 4,994 | 5 | 2 | 1 |

Each revised run took about 16.1 seconds. The anomaly run included one fixed steering observation, which both layers flagged. Incident correlation grouped the two alerts into one steering incident. The Chrome check confirmed the five dashboard sections, populated inventory and an incident visible after starting scenario 2 through the browser. The API tests cover incident transitions and the complete update sequence.

## Independent IDS evaluation

One evaluation unit is a two-second observation window after twelve seconds of normal warm-up. Eight seeded normal windows and five pre-labeled anomaly windows were evaluated. Positive cases cover an out-of-range payload, unexpected ID, short cadence, rapid repetition and a plausible in-range replacement. Labels come from the case definitions and only observable fields enter the IDS. Any alert in an evaluation window makes its prediction positive. Alert category is checked separately by Pytest.

| Measure | Result |
| --- | ---: |
| True positives / false positives | 4 / 0 |
| True negatives / false negatives | 8 / 1 |
| Precision | 100% |
| Recall | 80% |
| F1-score | 88.9% |
| False-positive rate | 0% |
| Median elapsed IDS processing from onset to first alert | 39.7 µs |
| Maximum elapsed IDS processing from onset to first alert | 99.9 µs |

For latency, the harness sums measured `perf_counter_ns` time inside the detector from the first anomaly observation to the first alert for detected positive units. In this sample detection happened on the first anomalous observation for all four detected windows, corresponding to 0 ms of trace-time delay. The processing measurements include detector calls and exclude virtual bus queueing, SQLite persistence and browser polling. Wall-clock timings vary between runs. The plausible in-range replacement remained in the positive denominator and produced no alert. [Per-window evidence](validation_results.json) · [Evaluation source](../evaluate.py)

## Software update evaluation

One unit is a signed package exercise on a target ECU, run through the service against a fresh evaluation database. Expected terminal states were assigned before execution. The five valid updates targeted the five separate ECUs. Invalid cases covered a corrupt image, untrusted signature, incompatible model and denied authorization. The two forced failures exercised interruption and post-installation validation failure.

| Measure | Observed result |
| --- | ---: |
| Valid update success with post-installation verification | 5/5 (100%) |
| Success among all attempts that entered installation | 5/7 (71.4%) |
| Invalid package rejection before installation | 4/4 (100%) |
| Recovery with previous installed and validated version restored | 2/2 (100%) |

Pytest separately verifies byte-for-byte restoration and restart recovery. [Per-update evidence](validation_results.json)

## Automated tests

`python -m pytest -q` completed with **24 passed in 12.02 s** after adding category selection. The dashboard API tests detected the expected category for all 12 saved examples and checked that each run generated an incident linked to its TARA threat. The default rotation also advanced to a new example on returning to the first category.

| Tests | Validated behavior |
| --- | --- |
| [IDS](../tests/test_ids.py) | Five models, legitimate repeat traffic, frame-label separation, rate, share, ID format, payload length, and both statistical checks. |
| [Incidents](../tests/test_incidents.py) | Incident creation, ECU and TARA attribution, correlation, filtering, invalid transitions, history, and persistence. |
| [Updates](../tests/test_updates.py) | Signed success, four invalid package classes, approval, competing or stale installs, preconditions, restore after installation and validation failure, exact image recovery, and recovery after restart. |
| [Dashboard API](../tests/test_dashboard.py) | Actual loopback HTTP frontend and data, normal traffic, all four anomaly categories and their rotation, incident review and export, complete update sequence, inventory and update export. |

The original and revised normal trials are single runtime checks. Episode and package measures cover the specified synthetic evaluation sets. [Limitations](limitations.md)
