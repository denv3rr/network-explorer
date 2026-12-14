# Network Explorer

Local-first network and host assessment for Windows, Linux, and macOS. It inventories this computer, reads the neighbor table, and can make a slow, identified check of a web host you are allowed to test.

Version 2 defaults to the safe profile. A port check of this computer reads the operating-system socket table. A connect scan is used for other hosts. External lookups stay off until you pass `--external`.

The repeatable research command is `nex audit`. It writes a case directory and does not run active web probes. See [CHECKS.md](CHECKS.md) for what each check establishes.

## Install

Python 3.9 or newer.

```bash
python -m pip install .
nex
```

That installs the `nex` command. From a checkout, `python run.py` runs the same program without installing it. A non-interactive run never installs missing packages unless `NEX_AUTO_INSTALL=1`.

## Commands

| Action | Command |
| --- | --- |
| Command line or console | `nex` |
| Environment check | `nex --doctor` |
| Local audit, with a case file | `nex audit --yes` |
| List saved cases | `nex cases` |
| Compare the two newest cases | `nex diff` |
| Repeat an audit and print the delta | `nex watch --interval 15m --yes` |
| Local case console | `nex ui` |
| Full local scan | `nex --all --yes` |
| This computer, top TCP ports | `nex --ports --yes` |
| Listening sockets | `nex --listeners --yes` |
| Compare two reports | `nex diff old.json new.json` |
| Explicit ports | `nex --ports 22,80,443 --host 127.0.0.1 --yes` |
| Neighbors as well | `nex --ports --discover --yes` |
| Wi-Fi | `nex --wifi --yes` |
| Network metadata | `nex --network --yes` |
| Firewall and antivirus | `nex --os --yes` |
| Bluetooth, 8 seconds | `nex --bluetooth --bt-seconds 8 --yes` |
| Public IP and vendor names | `nex --network --external --yes` |
| IP or domain lookup | `nex --lookup example.com --external --yes` |
| Outbound header and certificate check | `nex --outbound example.com --yes` |
| JSON and Markdown | `nex --os --json report.json --report report.md --yes` |

Add `--yes` when stdin is not a terminal. `--silent` also skips the confirmation.

## What a scan does

- **OS check** reads the local firewall profiles and registered antivirus, plus a baseline: disk encryption, Secure Boot, local administrators, password policy, sign-in flags, SMB signing, Remote Desktop, update age, DNS, proxy, and the connected Wi-Fi network. Sign-in flags cover automatic sign-in, the Guest account, accounts with no password, User Account Control, SMBv1, and the main SSH daemon settings. Saved passwords are not read. On Windows it uses PowerShell and falls back to `netsh`.
- **Network metadata** lists interface addresses, the IPv4 default gateway, and the connection type. IPv6 addresses are shown as bare addresses. Automatic 169.254 addresses on adapters without a lease are omitted. `--external` adds the public IP and its rough location.
- **Listening sockets** come from `netstat -ano` or `ss`, with the bind address and process. On this computer, `--ports` uses that table for TCP and finishes in one read. Loopback-only sockets stay informational.
- **Port scan** of another host is a non-blocking TCP connect scan in batches of 64, with one timeout per batch. The safe default is a short list, a rate limit, and no banner reads. `--protocol udp` probes a few well-known UDP services. Pass `--host` for other machines, or `--discover` to add addresses from the local neighbor table.
- **Wi-Fi** reads the OS scan cache (`netsh`, `nmcli`, or `airport`). A single approximate area is shown only when you pass both `--geo` and `--external`, and only if `MLS_API_KEY` or `GOOGLE_GEO_API_KEY` is set. Otherwise the fallback is the public IP location, labeled as such.
- **Bluetooth** listens for BLE advertisements for a few seconds.
- **Neighbors** are read from `arp -a` or `ip neigh`. Vendor names come from a local cache. `--external` fills unknown vendors from macvendors.co.
- **Outbound check** requests the HTTPS home page, reads the certificate, and resolves DNS. The default rate is 0.5 requests per second and the cap is 5. Active probing is separate and requires both `--outbound-active` and `--active-ok`.

## Profiles

| Profile | Port scan |
| --- | --- |
| `safe` (default) | Top TCP ports, no banners, about 200 ports per second |
| `normal` | Top TCP ports with HTTP banners |
| `aggressive` | TCP 1-1024 with banners |

An explicit port list such as `--ports 22,80,443` or `--ports 1-2000` replaces the profile's port selection. `--fast` forces the short TCP list.

## Reports

`--json` writes a versioned object with `modules`, `findings`, and any lookup or outbound result. The shape is described in [schema/assessment.schema.json](schema/assessment.schema.json). `--report` writes Markdown. Each finding has a stable id, a subject, and, when there is something to do, a "Do this" line. Evidence is kept when the check recorded it.

`nex audit` writes `cases/<host>/<timestamp>/` with `result.json`, `report.md`, and the raw command output under `evidence/`. `--case-dir` changes the root. Cases are kept. The rolling log under `logs/` is still pruned after 7 days.

`nex diff` compares the two newest cases for this computer. `nex diff old.json new.json` compares those files, and `nex diff new.json` compares that file with the previous case for the same host. The diff prints findings that were added, changed, or cleared. A change is the same id and subject with a different severity, title, detail, or suppression. An audit prints the same match against the previous case when the run finishes, and a one-line tally as each module finishes.

`nex` with no arguments opens a picker. Arrow keys move the filled row, and Enter confirms it. The choices are the command line, the local console, and exit. Enter on the first row opens the command line. `nex cases` lists the saved audits. `nex watch --interval 15m` repeats the local audit and prints the delta. The interval is at least 30 seconds. `nex ui` opens the console directly, on `127.0.0.1`, and opens a browser. The page is not reachable from another machine. Closing that page stops the program and returns you to the prompt. Ctrl+C does the same. If the page never opens, the program stays up until Ctrl+C.

A suppression file named `nex-suppress.json`, or passed with `--suppress`, has the form `{"suppress": [{"id": "NEX-LISTEN-445", "subject": "lab", "reason": "loopback", "until": "2027-01-01"}]}`. An `until` value has to be `YYYY-MM-DD`. A date that does not parse is rejected, and it does not hide the finding.

`--strict` exits 1 when an unsuppressed finding is high. A check that could not run also exits 1. Declining the confirmation exits 2.

## Logs

Logs are written to `logs/NEX_YYYYMMDD_HHMMSS.log` next to the program, or to `--log-dir`. Files older than 7 days are removed. Log lines do not include color codes.

## Permission

Use this on hosts and networks you own or have permission to test. Outbound checks contact the target. Active outbound probing can trip monitoring and needs `--active-ok`. External lookups send IP addresses or MAC vendors to third-party services.

## Troubleshooting

| Issue | What to check |
| --- | --- |
| Wi-Fi scan is empty on Windows | Run as Administrator and turn Location services on. `python run.py --doctor` reports both. |
| Public IP says disabled | Pass `--external`. |
| Port scan only shows this computer | That is the default. Pass `--host` or `--discover`. A check of this computer reads the socket table. |
| Bluetooth says unavailable | The radio is off, `bleak` is missing, or the Windows WinRT package was built for a different Python version. |
| Linux firewall is unknown | `ufw`, `firewalld`, `nft`, or `iptables` may need permission to read the rules. |

## License

MIT. See [LICENSE.md](LICENSE.md).
