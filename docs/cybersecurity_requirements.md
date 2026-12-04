# Cybersecurity requirements

All thresholds describe the five virtual models and their exercise. The evaluation uses independent episode labels.

| Requirement | Goal | Acceptance condition |
| --- | --- | --- |
| SR-01 | G-01 | Repeated payloads at nominal cadence produce no duplicate-rule flag. Three consecutive identical observations arriving ahead of the configured cadence produce a repetition flag. |
| SR-02 | G-02 | Known-model DLC or configured raw range violations trigger an alert. Once a baseline exists, eligible decoded observations can trigger a Z-score alert. Simulator source and ground-truth labels do not participate in analysis. |
| SR-03 | G-03 | An unexpected ID or frame format, or an increase beyond the configured rolling rate for a known ID, produces an alert. |
| SR-04 | G-04 | Dominance is computed from numerator and denominator in the same frame window. Known-ID dominance also needs an above-model rate. After warm-up, a sufficiently short interval can produce a statistical timing alert. |
| SR-05 | G-08 | An IDS alert results in a durable incident or an additional observation on a correlated incident. The record includes UTC timestamps, affected virtual ECU or unidentified network scope, category, severity, threat, observations, response, status and ordered history. The API rejects skipped stages and exports filtered records. |
| SR-06 | G-05 | Recompute the text image SHA-256 and verify the Ed25519 signature over the complete canonical manifest. Record and reject mismatches before any installation. |
| SR-07 | G-06 | Match target ID, platform and model, and accept only the next patch for the current validated version. Require a persisted approval and confirm idle traffic and a known-good installed image before writing a candidate. Recheck package verification before installation. |
| SR-08 | G-07 | Stage the text image, verify installed version and image, and commit success only after passing validation. Restore the previous validated version and exact image on interruption, failed validation or restart during installation. |
| SR-09 | G-07 | Persist inventory for all five ECUs, available version, eligibility, authorizations, events and confirmed version history. Export these records with verification and recovery evidence. |

[Requirements traceability](requirements_traceability.csv) · [Validation report](validation_report.md)
