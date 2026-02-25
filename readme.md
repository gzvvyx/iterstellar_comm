# ARES ↔ Rotator — CIP/EtherNet-IP Decoder

Decodes real communication between **ARES** (`10.42.0.33`) and the Ground
Station **Rotator** (`192.168.0.24`) captured in `data/network_capture.pcap`.

---

## What the capture actually contains

The PCAP is 87 seconds of traffic on TCP port 44818 (EtherNet/IP).
ARES talks to a **CIP Tag-Based** device (ControlLogix-style) using
named symbolic tags for all I/O — **not** attribute IDs.

### Protocol stack

```
Linux Cooked Capture v2 (link type 276, 20-byte SLL2 header)
  └─ IPv4 / TCP :44818
       └─ EtherNet/IP  SendUnitData (0x0070) — connected messaging
            └─ CPF:  ConnectedAddress (0x00A1) + ConnectedData (0x00B1)
                 └─ CIP MultipleServicePacket (0x0A)
                      └─ ReadTag (0x4C) / WriteTag (0x4D) sub-services
```

### Tags observed in the capture

| Tag                          | Direction        | Type | Meaning                      |
| ---------------------------- | ---------------- | ---- | ---------------------------- |
| `ElePosition_OUT`            | Rotator→ARES     | REAL | Current elevation (°)        |
| `AziPosition_OUT`            | Rotator→ARES     | REAL | Current azimuth (°)          |
| `M1_Ele_Engaged`             | ARES→ROT (read)  | BOOL | Elevation motor engaged flag |
| `M1_Ele_SC_Busy`             | ARES→ROT (read)  | BOOL | Elevation SC busy            |
| `M1_Ele_SC_Active`           | ARES→ROT (read)  | BOOL | Elevation SC active          |
| `M1_Ele_Stopped`             | ARES→ROT (read)  | BOOL | Elevation motor stopped      |
| `M0_Azi_Engaged`             | ARES→ROT (read)  | BOOL | Azimuth motor engaged flag   |
| `M0_Azi_SC_Busy`             | ARES→ROT (read)  | BOOL | Azimuth SC busy              |
| `M0_Azi_SC_Active`           | ARES→ROT (read)  | BOOL | Azimuth SC active            |
| `M0_Azi_SC_inVelocity`       | ARES→ROT (read)  | BOOL | Azimuth at commanded speed   |
| `M0_Azi_Stopped`             | ARES→ROT (read)  | BOOL | Azimuth motor stopped        |
| `Azi_Commanded_Jerk`         | ARES→ROT (write) | REAL | 40.0 deg/s³                  |
| `Azi_Commanded_Velocity`     | ARES→ROT (write) | REAL | 0.0 deg/s (initial)          |
| `Azi_Commanded_Acceleration` | ARES→ROT (write) | REAL | 25.0 deg/s²                  |
| `Azi_Commanded_Deceleration` | ARES→ROT (write) | REAL | 25.0 deg/s²                  |
| `Azi_SC_Commanded_Direction` | ARES→ROT (write) | INT  | direction flag               |
| `Ele_Commanded_Jerk`         | ARES→ROT (write) | REAL | 40.0 deg/s³                  |
| `Ele_Commanded_Velocity`     | ARES→ROT (write) | REAL | 0.0 deg/s (initial)          |
| `Ele_Commanded_Acceleration` | ARES→ROT (write) | REAL | 25.0 deg/s²                  |
| `Ele_Commanded_Deceleration` | ARES→ROT (write) | REAL | 25.0 deg/s²                  |
| `Ele_SC_Commanded_Direction` | ARES→ROT (write) | INT  | direction flag               |
| `M0_Azi_Arm`                 | ARES→ROT (write) | BOOL | Arm azimuth motor            |
| `M1_Ele_Arm`                 | ARES→ROT (write) | BOOL | Arm elevation motor          |
| `M0_Azi_SC_Enable`           | ARES→ROT (write) | BOOL | Enable Azi servo             |
| `M1_Ele_SC_Enable`           | ARES→ROT (write) | BOOL | Enable Ele servo             |
| `M0_Azi_SC_Run`              | ARES→ROT (write) | BOOL | Run azimuth                  |
| `M1_Ele_SC_Run`              | ARES→ROT (write) | BOOL | Run elevation                |
| `M0_Azi_StopCommand`         | ARES→ROT (write) | BOOL | Stop azimuth                 |
| `M1_Ele_StopCommand`         | ARES→ROT (write) | BOOL | Stop elevation               |
| `M0_Azi_PC_RUN`              | ARES→ROT (write) | BOOL | PC run azimuth               |
| `M1_Ele_PC_RUN`              | ARES→ROT (write) | BOOL | PC run elevation             |

### Observed motion sequence

```
t=  0.0s  ARES polls Ele=90.0° Azi=0.0° (initial parked position)
t= 16.7s  ARES writes motion parameters (Jerk=40, Accel=25, Decel=25)
           Arms both motors, enables servos
t= 17.7s  Runs servos (SC_Run=True)
t= 18.7s  Disables servos, reads stopped flags, sends StopCommand
           Resets all control bits to False
t= 33.0s  Rotator moves: Elevation descends 90°→0° at ~1.25°/step
t= 50.0s  Ele=0.0° Azi=0.0°  (horizon)
t= 63.4s  Rotator moves: both axes, tracking a satellite pass
           Ele 0°→90°, Azi 0°→90°  (curved trajectory)
t= 86.8s  Final position: Ele=90.0° Azi=90.0°
```

---

## Build

```bash
# Prerequisites
sudo apt install libpcap-dev   # Debian/Ubuntu
# or: brew install libpcap     # macOS

cargo build --release
```

---

## Usage

### Decode the PCAP file

```bash
cargo run --release --bin decode_pcap -- --file network_capture.pcap
```

Output (excerpt):
```
[   0.000] ── HANDSHAKE RegisterSession  session=0x348D0171 ──
[   0.006] ROT→ARES  Ele= 90.0000°  Azi=  0.0000°
[  16.659] ARES→ROT  GetAttributeAll (identity probe)
[  16.664] ARES→ROT  READ   M1_Ele_Engaged, M1_Ele_SC_Busy, ...
[  16.671] ARES→ROT  WRITE Azi_Commanded_Jerk          =    40.0000  (REAL)
[  16.671] ARES→ROT  WRITE Azi_Commanded_Deceleration  =    25.0000  (REAL)
[  16.685] ARES→ROT  WRITE M1_Ele_SC_Enable             =      True  (BOOL)
[  16.693] ARES→ROT  WRITE M0_Azi_Arm                   =      True  (BOOL)
[  17.693] ARES→ROT  WRITE M1_Ele_SC_Run                =      True  (BOOL)
[  32.983] ROT→ARES  Ele= 89.9939°  Azi=  0.0000°
...
[  80.407] ROT→ARES  Ele= 90.0000°  Azi= 90.0000°
```

Show poll requests too (very verbose):
```bash
cargo run --release --bin decode_pcap -- --file network_capture.pcap --show-polls
```

### Run the Rotator simulator (for live testing with real ARES)

```bash
cargo run --release --bin rotator_sim
# Point ARES at this machine's IP on port 44818
```

---

## Tests

```bash
cargo test                    # all unit + integration tests
cargo test -- --nocapture     # with output
```

### Test coverage

**Unit tests** (inside each module):
- `sll2`: parse valid frame, reject too-short frame
- `enip`: RegisterSession round-trip, session response patches handle, CPF item parsing
- `cip`: PollPosition classification, MultiRead, WriteTag REAL, WriteTag BOOL,
  MultiWrite batch, position response decode, GetAttributeAll

**Integration tests** (real TCP):
- `handshake_succeeds` — RegisterSession returns non-zero session
- `poll_position_recognised` — ElePosition_OUT + AziPosition_OUT → PollPosition
- `write_motion_params_decoded` — 4× REAL writes decoded correctly
- `write_bool_arm_true` — standalone WriteTag BOOL=True
- `write_bool_stop_command_false` — multi WriteTag BOOL=False
- `motor_status_read_decoded` — 7-tag status poll
- `position_response_decode_90_0` — Rotator response Ele=90°, Azi=0°
- `full_sequence_poll_status_arm_run` — 5-step startup sequence end-to-end

---

## Project layout

```
interstellar_comm/
├── Cargo.toml
├── README.md
├── src/
│   ├── lib.rs              module declarations
│   ├── sll2.rs             Linux Cooked Capture v2 (link type 276)
│   ├── enip.rs             EtherNet/IP header + CPF item parser
│   └── cip.rs              CIP service decoder (ReadTag/WriteTag/MSP)
│                           + RotatorPosition response decoder
└── src/bin/
    ├── decode_pcap.rs      PCAP reader binary
    └── rotator_sim.rs      TCP server Rotator simulator
└── tests/
    └── integration_test.rs end-to-end TCP integration tests
└── data/
    └── network_capture.pcap
```