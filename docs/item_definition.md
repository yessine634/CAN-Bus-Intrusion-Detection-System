# Item definition

AutoShield-CAN IDS is an educational automotive cybersecurity item. It observes CAN-like traffic produced by five Python ECU models and provides local incident review and virtual software update workflows.

| Virtual ECU | CAN ID | Nominal period | Published state | Initial software |
| --- | --- | --- | --- | --- |
| Engine | `0x0C0` | 10 ms | RPM, throttle, coolant, load and ignition | 1.0.0 |
| Brake | `0x1A0` | 10 ms | Pressure, speed, ABS and pedal state | 1.0.0 |
| Steering | `0x2B0` | 10 ms | Signed angle, torque and steering status | 1.0.0 |
| Transmission | `0x1F0` | 20 ms | Gear, output speed and lockup | 1.0.0 |
| Body control | `0x4B0` | 100 ms | Door, lock, window and light state | 1.0.0 |

The item includes the ECU models, queue, observation interface, two-layer IDS, incident workflow, text package verifier, software inventory and local web dashboard. The terminal dashboard and original simulator entry points remain available. A browser on the same host is the operator interface. SQLite is the persistent store. The simulated ECU software version and image are records in that store.

The traffic model publishes status. It has no actuator, receiving control ECU, physical CAN connection, vehicle gateway or over-the-air service. The advertised bus speed in the original source is simulator metadata. Safety impact ratings in the TARA reflect the modeled context and hypothetical effects of consuming incorrect observations. No functional safety classification was performed.

[TARA asset and damage scenarios](TARA.csv) · [Architecture and trust assumptions](architecture.md)
