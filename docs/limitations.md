# Remaining limitations

- AutoShield demonstrates selected objectives of four automotive references in a local educational simulation. Certification, regulatory approval, functional safety classification and production use are outside its scope.
- ECU models publish example signals. The Python queue approximates broadcast, with no hardware timing, bit arbitration, retransmission, error handling or actuation. Host scheduling changes observed rates.
- The IDS is passive. An arbitration ID identifies a message in the model and does not establish who sent it. Nominal-cadence repeats and plausible value changes can escape detection. Short normal baselines, new modes, extended runs and atypical scheduling can change alert behavior. The payload detector models a subset of decoded signals.
- Episode-level metrics come from a small synthetic set made from the same ECU models as the demonstrator. They describe those episodes and are not estimates for production vehicles, novel traffic or detection per frame.
- Incident correlation retains first and latest observation evidence plus a count. SQLite provides local persistence, with no fleet data collection, append-only storage, independent analyst identity or long-term retention policy.
- The update simulator trusts the local user and database. Its local signing key is stored in the database, with no separate protected trust anchor, signer, revocation, credential management or production authorization. A local process able to modify the database can modify its records and signing state.
- An update changes only the recorded text image and version. It does not change ECU signal generation. Recovery uses a previous image in the same SQLite database and is aimed at an interrupted update, not database loss or corruption.
- The default web server runs on loopback and assumes one running process per database. It is not configured as a remotely accessible or multi-user service.
