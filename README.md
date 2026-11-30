# ATB1113 SC Pairing Tester

A BLE pairing diagnostic tool for inspecting Secure Connections (SC), comparing Legacy pairing, and analyzing btsnoop captures.

The Windows desktop interface is in Chinese. This README and the repository description are in English.

## Features

- **Live Windows pairing:** scan for BLE peripherals, select a target, or wait for an advertisement and pair immediately. The default target name is `BLE RMC`.
- **Windows HCI capture:** collect BTHPORT ETW events, convert raw HCI records to btsnoop, and analyze the pairing sequence.
- **Protocol simulation:** run two Bumble software stacks through successful SC pairing, an intentionally stalled public-key exchange, or Legacy fallback.
- **Offline analysis:** inspect Linux monitor and H4 btsnoop files, including a ZIP containing one capture. Reassemble ACL fragments and report SMP messages, public-key validation, encryption events, and disconnections.
- **Dedicated HCI mode:** pair with a real peripheral through Bumble and a compatible independent HCI controller.
- **Local reports:** save JSON and text output while keeping simulations separate from physical-device measurements.

**This is a diagnostic tool, not a verified ATB1113 firmware fix or an Android compatibility patch.**

## Quick start on Windows

Requirements: Windows 10 or newer with a BLE adapter, Python 3.12 with Tkinter, and administrator privileges for HCI capture. The commands below use [uv](https://docs.astral.sh/uv/) to create an isolated environment.

```powershell
git clone https://github.com/ningaiyue521-coder/atb1113-sc-pairing-tester.git
cd atb1113-sc-pairing-tester
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Alternatively, run `setup.cmd`, then double-click `start.cmd`.

### Test a short advertising window

1. Keep the desired firmware configuration on the board. The tool does not flash firmware or change its SC setting.
2. Enter the advertised name and click the button for waiting for an advertisement and pairing immediately.
3. Put the board into pairing/advertising mode.
4. Wait for the pairing result and automatic report export.

The scanner waits up to 120 seconds and starts pairing as soon as the target appears. It does not wait for a fixed scan to finish first.

The optional unpair checkbox removes **only the selected target's Windows bond** before testing. The peripheral must also allow fresh pairing. An existing bond is reported as `ALREADY_PAIRED_NOT_FRESH`, not counted as a new successful handshake.

## Interpreting results

| Evidence | What it establishes | What it cannot establish by itself |
| --- | --- | --- |
| Windows pairing API | System pairing status, duration, connection transitions, confirmation events | Negotiated SC flags or the underlying SMP sequence |
| Complete HCI capture | Messages observed at the host/controller interface and their order | Peripheral firmware internals or application-level reception |
| Filtered ETW capture | Available headers, lengths, timing, connection events | Missing payload fields or proof an omitted packet was never sent |
| Software simulation | Behavior of the configured Bumble scenario | ATB1113 silicon behavior or a specific Android/Linux stack |

`ENCRYPTION_OBSERVED` means a successful encryption event was captured. It does not independently prove that a bond was saved or will survive a restart.

A missing peer public key identifies an observed stopping point. It does not distinguish failed reception, unavailable local keys, blocked transmission, or capture filtering. A Windows `FAILED` status alone cannot identify a firmware root cause.

## Windows HCI logging

For each live pairing attempt, the tool creates its own bounded BTHPORT ETW session and stops/deletes that session afterward. It stores the ETL, decoded event JSON, btsnoop, and analysis under `reports/hci/`.

To request complete security-packet payloads, it temporarily changes these values under `HKLM\SYSTEM\CurrentControlSet\Services\BthPort\Parameters`:

| Value | Temporary setting |
| --- | --- |
| `MaxEtwBytes` | `1024` |
| `EtwDropLargeEvents` | `0` |
| `EtwLogSensitiveData` | `1` |

The previous existence, type, and value of each setting are backed up and restored when the attempt ends or is canceled. A named mutex prevents overlapping full-packet sessions. Requesting full logging does **not** guarantee every driver will apply it immediately: inspect the capture warnings and recorded lengths.

The tool does not change `SmpDebugEnabled` or `SimplePairingDebugEnabled`, install drivers, access serial ports, or flash the peripheral.

After an unexpected application termination, recover the previous settings from an elevated terminal:

```powershell
.\.venv\Scripts\python.exe fullpacket.py restore
```

The next full-packet test also attempts recovery. Recovery information remains in `reports/hci/full_logging_restore.json` until restoration succeeds.

**Full HCI traces may contain pairing keys and HID data.** Reports stay local, and analysis summaries omit key bytes. Customer captures, physical-test reports, local environments, and downloaded reference sources are excluded from this repository.

## Software simulations

| Scenario | Configuration | Expected result |
| --- | --- | --- |
| `sc_ok` | Both software peers support SC | Pairing and encryption complete |
| `sc_silent` | Virtual responder intentionally stops processing the initiator public key | Stops after Request, Response, and initiator Public Key |
| `legacy` | Virtual responder disables SC | Legacy pairing and encryption complete |

The initiator uses NoInputNoOutput, bonding without MITM, a 16-byte encryption key size, and key-distribution request masks `0x05`/`0x07`.

The stalled scenario is **deliberate fault injection**. The harness stops waiting after two seconds by default. This is not a measured peripheral timeout or the protocol's 30-second timeout.

## Command line

```powershell
# Artificial stalled SC exchange.
.\.venv\Scripts\python.exe cli.py --out simulation.json simulate sc_silent

# Analyze a capture without modifying it.
.\.venv\Scripts\python.exe cli.py --out analysis.json analyze capture.btsnoop

# Immediately pair when the target advertises.
.\.venv\Scripts\python.exe cli.py --out windows.json watch --name "BLE RMC"

# Use a dedicated HCI controller.
.\.venv\Scripts\python.exe cli.py --out hci.json hci usb:0 AA:BB:CC:DD:EE:FF
```

For dedicated HCI mode, add `--legacy` to make the initiator not advertise SC support, or `--address-type random` for a random peer address. A controller managed by Windows generally cannot simultaneously be opened as an independent raw USB HCI device. See [Bumble's Windows transport notes](https://google.github.io/bumble/platforms/windows.html).

Offline analysis and simulation can also run on Linux. Desktop pairing and ETW are Windows-specific. Dedicated HCI testing requires an appropriate controller and transport; it does not automatically reproduce the customer's host stack.

## Tests

```powershell
uv pip install --python .venv\Scripts\python.exe pytest
.\.venv\Scripts\python.exe -m pytest -q
```

Tests cover actual software-stack SC/Legacy pairing, fault injection, ACL reassembly, H4 directions, reused handles, malformed/truncated input, and ETW-to-H4 conversion. An optional local regression capture can be supplied through `SC_TEST_CAPTURE`; no private fixture is committed. Live radio behavior and registry restoration require local verification.

## References

- [Bumble Bluetooth stack](https://github.com/google/bumble)
- [Bleak BLE client](https://github.com/hbldh/bleak)
- [Wireshark Bluetooth capture setup](https://wiki.wireshark.org/CaptureSetup/Bluetooth)
- [Microsoft Bluetooth Virtual Sniffer](https://learn.microsoft.com/en-us/windows-hardware/drivers/bluetooth/testing-btp-tools-btvs)
- [Bluetooth Security Manager specification](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host/security-manager-specification.html)

## License

MIT License for project source. Third-party dependencies retain their respective licenses.
