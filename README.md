# AutoShield-CAN IDS

AutoShield simulates a vehicle network with five Python ECU models and a passive, two-layer intrusion detector. The local HTML, CSS and JavaScript dashboard adds an academic TARA, persistent incident review and a signed text-only update exercise. It demonstrates selected objectives from ISO/SAE 21434:2021, ISO 24089:2023, UN R155 and UN R156. Certification and vehicle, CSMS and SUMS approval are outside the project scope.

## Start the dashboard

Use a native CPython installation, version 3.10 or newer. Commands run from the `CAN-Bus-Intrusion-Detection-System` folder. The project was verified on Windows with CPython 3.13.9.

```powershell
python -m venv .venv-win
.\.venv-win\Scripts\python.exe -m pip install -r requirements.txt
.\.venv-win\Scripts\python.exe run_web_demo.py --open
```

On macOS or Linux, use `python3 -m venv .venv` and substitute `.venv/bin/python` in the install, launch and test commands. On Windows, **Start Web Demo.cmd** opens the browser after dependencies are installed. In this workspace the launcher can also use the CPython runtime under `.tooling/cpython/tools`. The MSYS Python environment provided with the original workspace could run the original demo, but the PyPI cryptography wheel requires a compatible Python build.

Open [the local dashboard](http://127.0.0.1:8765/) if the browser does not open. Press Ctrl+C in the server terminal to stop it. Incidents, inventory and updates persist in `data/autoshield.sqlite3`. Launch with `--db path/to/another.sqlite3` to run a separate exercise.

## Run the six scenarios

| Scenario | Dashboard action | Expected observation |
| --- | --- | --- |
| 1 · Normal CAN traffic | Select **Normal CAN traffic** in Intrusion Detection. | Five virtual ECUs publish traffic on the local queue. Review live counts and the alert feed. |
| 2 · Cybersecurity anomaly | Pick an **Anomaly category** and click **Run anomaly**. Use **Rotate through all four** to change categories on successive runs. | The IDS analyzes a saved example after normal traffic. Each category has three examples. Open the matching incident under **UN R155 — Cybersecurity Monitoring** to review it. |
| 3 · Valid software update | Choose an ECU and the valid scenario, then **Create package**. Verify, authorize, begin installation, write the simulated image and run the post-installation check. | The confirmed patch version advances. The inventory and update record show the decision and verification history. |
| 4 · Corrupted software package | Create the corrupted package and select **Verify package**. | The SHA-256 check fails and the package is rejected before installation. |
| 5 · Unauthorized software update | Create the unauthorized package, verify it and select **Authorize update**. | The local release policy denies approval and rejects the package before installation. |
| 6 · Failed software installation | Create the failed-installation package and advance it through **Write simulated image**. | An interruption restores the last validated image and version. Recovery appears in history. |

Installation starts after the traffic run has finished. The engineering panel shows package checks and installation stages. The management panel shows available, validated and installed versions, eligibility and release history. The incident and update export buttons download JSON reports. The original Rich terminal interface remains in the project.

## Validate

```powershell
.\.venv-win\Scripts\python.exe -m pytest -q
.\.venv-win\Scripts\python.exe evaluate.py
```

The original normal-traffic baseline raised 2,197 alerts across 4,922 frames. The revised normal demonstration recorded zero alerts across 5,028 frames. These runs are individual observations. The separate evaluation measures independently labeled episodes and includes a missed plausible in-range change. [Validation report](docs/validation_report.md) · [Machine-readable evidence](docs/validation_results.json)

- [Item definition](docs/item_definition.md), [architecture](docs/architecture.md), [TARA](docs/TARA.csv) and [requirements traceability](docs/requirements_traceability.csv)
- [Normative coverage matrix](docs/normative_coverage_matrix.md) and [remaining limitations](docs/limitations.md)

## Source attribution

Janani authored the original AutoShield-CAN IDS. The original README, TARA and visual materials are preserved as historical project artifacts. The current risk and validation documents supersede the historical classifications and figures. [Upstream project](https://github.com/Janani2436/CAN-Bus-Intrusion-Detection-System) · [Historical README](docs/README.original.md) · [Original TARA](docs/AutoShield_CAN_IDS_TARA.docx)
