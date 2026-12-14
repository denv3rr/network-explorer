# Check catalog

Each entry is what the check reads, the finding it can produce, and the limit of that finding. Findings are observations. They are not a certification, and they do not include steps for using a service.

## Local TCP sockets — `NEX-LISTEN-<port>`

- Reads `netstat -ano` on Windows and `ss -lntup` on Linux. Process names on Windows come from `tasklist`, not `netstat -b`.
- Establishes the bind address, port, protocol, and process id of sockets in the LISTENING state.
- A loopback-only socket is informational, and only when the port is on the named exposure list. A socket bound to `0.0.0.0`, `::`, or a LAN address keeps the exposure severity for that port.
- A socket bound beyond loopback on any other TCP port is `NEX-LISTEN-<port>` at info. That is how a new listener shows up in `nex diff`. Loopback-only sockets on unlisted ports are omitted.
- Each listener can carry a `reachability` judgment: `local`, `not-enforcing`, `allowed`, `no-allow-rule`, `mixed`, or `unknown`. It is read from inbound firewall rules. It does not prove that another computer can complete a handshake. A program-specific allow rule can still permit a port that no port rule names, and an allow rule for every port is not treated as permission for one port. A profile-specific rule stays unknown when the active profile was not read. A failed rule listing stays unknown instead of "no allow rule."
- Does not prove that another computer can complete a connection. The host firewall can still drop that traffic. A connect from this computer to itself does not test that either.
- This is the audit path. A Windows connect scan of closed ports waits on SYN retransmissions (`TCP_MAXRT` / `SIO_TCP_INITIAL_RTO`), and it cannot see the bind address. The socket table answers both problems in one read.

## Remote TCP connect — `NEX-PORT-<port>`

- Used only when the target is not this computer.
- Non-blocking `connect`, in batches of 64. That matches the default Winsock `FD_SETSIZE`. Every socket in a batch shares one timeout, and the rate limit spaces batches rather than sleeping before each port.
- Establishes that this computer completed a TCP handshake.
- Does not establish the bind address, the process, or what the service will allow after the handshake.

## UDP probes

- Sends the existing payload for ports 53, 123, 137, 161, and 1900, and a short datagram otherwise.
- A missing reply is not proof that the port is closed. The timeout is longer than TCP because silence is the common result.

## Firewall and antivirus

- `NEX-OS-FW-OFF`, `NEX-OS-FW-PARTIAL`, `NEX-OS-FW-PUBLIC`, `NEX-OS-FW-UNKNOWN`
- `NEX-OS-AV-MISSING`
- `NEX-OS-DEFENDER-RTP` when Microsoft Defender real-time protection is off. The severity stays medium when another product is registered.
- Windows reads firewall profiles with `Get-NetFirewallProfile`, then `netsh`. Antivirus names come from Security Center. Defender state comes from `Get-MpComputerStatus`.
- Does not prove that a registered product is blocking malware, or that an enabled firewall rule allows a particular inbound connection.

## Host baseline

Collected with one local PowerShell script on Windows, or the equivalent read-only tool on Linux and macOS.

| Finding | What it means |
| --- | --- |
| `NEX-OS-SECUREBOOT` | Firmware reported Secure Boot off. |
| `NEX-OS-BITLOCKER` | A volume reported encryption protection off. |
| `NEX-OS-PASSWORD` | Minimum password length is 0. |
| `NEX-OS-LOCKOUT` | Lockout threshold is never. |
| `NEX-OS-ADMIN-GUEST` | Guest is in the local Administrators group. |
| `NEX-OS-SMB-SIGNING` | SMB server does not require signing. |
| `NEX-OS-RDP-NLA` | Remote Desktop is enabled and Network Level Authentication is off. |
| `NEX-OS-RDP` | Remote Desktop is enabled and NLA is on. |
| `NEX-OS-UPDATES` | The newest recorded hotfix is more than 60 days old. |
| `NEX-WIFI-CURRENT` | This computer is associated to an open or WEP network. |
| `NEX-OS-PROXY` | A WinHTTP proxy is set. |
| `NEX-OS-DNS` | The DNS resolvers reported for this computer. The server list is the detail, so a change since the last case shows up in the diff. |
| `NEX-OS-DNS-PUBLIC` | At least one resolver is not a private, loopback, or link-local address. |
| `NEX-OS-AUTOLOGON` | Windows automatic sign-in is on. The account name is recorded. A saved password is not read. |
| `NEX-OS-GUEST` | The Guest account is enabled. This is separate from Guest being an administrator. |
| `NEX-OS-PASSWORD-OPTIONAL` | An enabled account does not require a password. On Linux this is root or a human account whose status is "no password." |
| `NEX-OS-PASSWORD-NEVER` | An enabled Windows account is set so its password does not expire. |
| `NEX-OS-UAC` | User Account Control is off. |
| `NEX-OS-UAC-PROMPT` | User Account Control is on and does not ask before an administrator program runs. |
| `NEX-OS-SMB1` | The SMB server still offers SMBv1. |
| `NEX-OS-SSH-ROOT` | The main sshd config sets PermitRootLogin to yes. |
| `NEX-OS-SSH-EMPTY` | The main sshd config sets PermitEmptyPasswords to yes. |

Unknown is recorded in the case and is not treated as a failure. The commands are `Confirm-SecureBootUEFI`, `Get-BitLockerVolume`, `net accounts`, `net localgroup Administrators`, `Get-SmbServerConfiguration`, `Get-LocalUser`, the Winlogon and User Account Control registry values, the Remote Desktop registry values, `Win32_QuickFixEngineering`, `Get-DnsClientServerAddress`, `netsh winhttp show proxy`, and `netsh wlan show interfaces`.

The Winlogon read uses `AutoAdminLogon` and `DefaultUserName` only. `DefaultPassword` is not requested. Linux reads the main `/etc/ssh/sshd_config` file and stops at the first `Match` block, so a drop-in or a conditional block is not a finding. `passwd -S` contributes the status word for root and for accounts whose numeric id is from 1000 through 59999. Home directories and password hashes are not stored. macOS reads `autoLoginUser` and `GuestEnabled` from the login window preferences.

## Nearby Wi-Fi — `NEX-WIFI-OPEN`, `NEX-WIFI-WEP`

- Reads the OS scan cache (`netsh`, `nmcli`, or `airport`).
- Names a network that advertises open or WEP authentication.
- Does not join the network and does not test the password.

## Web review — `NEX-WEB-*`, `NEX-TLS-*`

- One HTTPS request, the certificate, and DNS. This is included when you pass `--outbound`.
- `nex audit` does not turn on active path probing. That still requires `--outbound-active` and `--active-ok`.
- A missing header or an expiring certificate is a property of the response that was fetched. It is not a statement about every page on the site.

## Cases, suppressions, and diffs

- `nex audit` writes `cases/<host>/<timestamp>/result.json`, `report.md`, and `evidence/`.
- The JSON shape is `schema/assessment.schema.json`.
- `nex-suppress.json` or `--suppress` marks a finding ignored until a date: `{"suppress": [{"id", "subject", "reason", "until"}]}`. `--strict` ignores suppressed high findings.
- `nex diff` with no files compares the two newest cases for this computer. One file compares that case with the previous case for the same host. Two files compare those files.
- Findings are matched on id and subject. Severity, title, detail, and suppression count as a change. Evidence, such as a process id, does not. The plain-language "Do this" line is not part of the match.
- High and medium findings are the ones to change. Info findings are a record so the next comparison can show what moved.
- `nex watch` repeats the local audit. The first cycle prints the full result. Later cycles print the match against the previous case.
- `nex` with no arguments opens a picker for the command line, the local console, or exit.
- `nex ui` reads the same case directory. It binds to loopback only. Closing the browser page stops the program. A refresh, or another open tab, does not. Ctrl+C stops it too. If the page never opens, it stays up until Ctrl+C.
