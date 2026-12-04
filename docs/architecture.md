# Architecture

```mermaid
flowchart LR
    ECU["Five Python ECU models"] --> BUS["Virtual CAN queue"]
    BUS --> OBS["Observable frame fields"]
    FIX["Fixed dashboard test observation"] --> OBS
    OBS --> IDS["Deterministic rules and statistical baselines"]
    IDS --> EVENTS["Incident records and review history"]
    PKG["Signed text package"] --> ENG["Verification, authorization and recovery"]
    ENG --> DB["SQLite inventory and update history"]
    EVENTS --> DB
    WEB["Loopback dashboard"] <-->|HTTP and JSON| API["Local Python server"]
    API --> IDS
    API --> DB
```

- The software bus delivers frames to registered listeners. The dashboard shows recent CAN IDs, payloads, timestamps, model activity, and rates measured by the backend. Threading affects observed cadence. The bus drains its queue before a run completes.
- The IDS receives `Observation` values containing only the identifier, frame format, payload and timestamp. Rules check per-ID rate, off-cadence repetition, decoded range or length, unexpected IDs, and recent window share. The statistical layer fits per-ID Z-score baselines to decoded fields and inter-arrival timing. Ground-truth labels live in the evaluation harness.
- After normal traffic, the dashboard's anomaly scenario analyzes one of three saved examples for the selected category. The default dashboard choice cycles through Replay, Spoofing, Flooding and Fuzzing. The saved records go directly to the same IDS and incident persistence path. The normal run supplies the statistical baseline, and the selected category stays outside the detector input.
- The incident service associates evidence with TARA threats. It records the first and latest observations and a count for observations correlated by run, category and CAN identifier while an incident is detected or under review.
- The update service checks a signed package, records approval, verifies installation preconditions, stages the text image, and validates and commits it or rolls it back. SQLite transactions apply inventory and history changes together. The app expects one local dashboard server per database.
- The server binds to loopback and checks host and origin on writes. The browser has a local operator role. The filesystem and local operator are trusted for the exercise. The signing key and records share the database and this trust boundary.

| Responsibility | Sources |
| --- | --- |
| ECU models and simulation | [ECU models](../simulator/ecu_nodes.py), [virtual bus](../simulator/virtual_can_bus.py) |
| Observation, rules and statistics | [IDS](../detector/ids_detector.py), [saved examples](../simulator/observations.py) |
| Monitoring and review | [Incidents](../management/incidents.py), [storage](../management/storage.py) |
| Signing, installation and records | [Updates](../management/updates.py), [sample image](../management/firmware_demo.txt) |
| HTTP and browser | [HTTP service](../run_web_demo.py), [dashboard](../web_demo/index.html), [JavaScript](../web_demo/app.js) |
