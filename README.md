# PrivacyScanner

A small PowerShell toolkit for Windows that shows which apps talk to the internet, which of those connections look like tracking, and who can connect to your PC.

The scanner changes no Windows settings and needs nothing installed: it uses Windows PowerShell 5.1 and built-in Windows tools.

## Quick start

Open PowerShell **as Administrator**, go to this folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Scan-Connections.ps1 -DurationSeconds 60
```

Use your PC normally while it runs. Results appear in the console and are saved in `reports\`:

- `report_<date>.html`: the full report, to open in a browser
- `connections_<date>.csv`: every connection, for Excel or further analysis

## What it reports

1. **Apps sending data to the internet:** hosts contacted, publisher, signature and data sent. Flags apps that are not validly signed or that run from Temp, Downloads or AppData.
2. **Telemetry, analytics and tracking connections**, each with a confidence level and a reason.
3. **Inbound connections:** devices that connected to this PC during the scan.
4. **Listening apps:** programs that accept connections from the network.
5. **Remote-access and tunnelling tools**, installed or running (TeamViewer, AnyDesk, Tailscale, ngrok and others).
6. **Windows settings:** Remote Desktop, Remote Assistance, WinRM, SSH, firewall, shared folders, diagnostic data and advertising ID.

## Administrator or not?

The scanner works either way, but sees much more as Administrator.

| | Administrator | Standard user |
|---|---|---|
| Method | Records Windows network events | Checks the TCP table about 10 times a second |
| Short TCP connections | Yes | Most; those under about 0.1 s may be missed |
| UDP, including QUIC / HTTP3 | Yes | No |
| Inbound connections | TCP and UDP | TCP only |
| Data sent per app | Yes | No |
| Host names | Yes, except for apps using private DNS | Few on newer Windows builds |

The `Capture:` line in the output shows which method was used. The temporary recording is deleted when the scan ends.

## Options

| Option | Default | Purpose |
|---|---|---|
| `-DurationSeconds` | `30` | How long to watch |
| `-IntervalSeconds` | `3` | How often to refresh process and DNS details |
| `-OutputDir` | `reports` | Where to save the results |
| `-BlocklistPath` | none | Extra tracker list on disk (hosts file, plain domains or `\|\|domain^`) |
| `-NoTrace` | off | Skip the network recording, even as Administrator |

## Tracker confidence levels

| Level | Meaning |
|---|---|
| **High** | The host, or the real host behind an alias, is on a tracker list |
| **Medium** | Indirect evidence, such as an address shared with other sites, or a guess from a word in the name |
| **Low** | Small amounts sent at regular intervals; may only be a keep-alive (Administrator only) |

To adjust detection, edit `tracker-domains.txt`:

```text
example-tracker.com     Advertising    # this domain and its subdomains
collector*.example.com  Telemetry      # * matches any text
!stats.example.org                     # never flag on a name guess alone
```

## Optional: turn off Remote Assistance and update sharing

> **This script changes system settings.** It needs Administrator and has no undo option.

```powershell
powershell -ExecutionPolicy Bypass -File .\Disable-RemoteAssist-DO.ps1
```

It turns off Remote Assistance and its firewall rules, and stops Windows Update from exchanging downloads with other PCs (Delivery Optimization). Updates still download from Microsoft. The result is written to `Disable-RemoteAssist-DO.log`.

To reverse it, turn on **Allow Remote Assistance connections to this computer** in System Properties > Remote, and **Allow downloads from other devices** in the Delivery Optimization settings.

## Files

| File | Purpose |
|---|---|
| `Scan-Connections.ps1` | The scanner |
| `NetTrace.cs` | Network recorder, loaded by the scanner; keep it in the same folder |
| `tracker-domains.txt` | Editable tracker list; keep it in the same folder |
| `Disable-RemoteAssist-DO.ps1` | Optional settings change described above |
| `reports\` | Saved scan results |

## Limits

- A scan covers only the time it runs. Use a longer duration to see more.
- It shows who talks to where, not what is sent.
- Many browsers look up names privately, so some trackers stay unidentified. The report says how many addresses have no known name.
- Connection attempts blocked by the firewall are not listed.
- Very heavy traffic can fill the 256 MB recording and lose the earliest events. The scanner warns you if this happens.
- To name unknown addresses, the scanner sends reverse DNS lookups to your DNS server.

## Before sharing

Reports and the log can contain your computer name, user name, installed apps and the addresses you contacted. Review or remove them before sharing this folder or publishing it.

## Troubleshooting

- **"Cannot load NetTrace.cs":** the file must be in the same folder as `Scan-Connections.ps1`.
- **`Capture: TCP polling only`:** PowerShell is not running as Administrator, `-NoTrace` was used, or the recording failed. A failure prints a warning with the cause.
- **Many unknown host names:** run as Administrator. Names may still be missing for browsers.
