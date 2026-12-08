# netcheck

Pre/post network change validation over **SSH or console cable**: snapshot, diff, explain, report.

> Work in progress: Phases 1-4 done. The full README with screenshots comes in Phase 5.

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# Demo without any device: replay recorded Cisco IOS output
netcheck pre  -c CHG-0042 -i inventories/example.yaml --mock examples/mock
netcheck post -c CHG-0042 -i inventories/example.yaml --mock examples/mock
netcheck diff   -c CHG-0042 --intent examples/intent.yaml --details
netcheck report -c CHG-0042 --intent examples/intent.yaml     # -> reports/CHG-0042.html

# On site, console cable, no inventory file
netcheck ports
netcheck pre -c CHG-0042 --serial COM3 --type cisco_ios --name SW-ACCESS-03

# Through a console server (reverse telnet to line 5)
netcheck pre -c CHG-0042 --console-server 192.0.2.200 --console-port 2005 --name SW-DIST-02
```

Supported platforms: `cisco_ios` / `cisco_xe`, `cisco_nxos`, `fortinet` (FortiGate).

| Connection | Inventory fields | Notes |
|---|---|---|
| SSH | `host`, optional `port` | `--legacy-ssh` for SHA-1-only devices (see below) |
| Console cable | `serial_port`, optional `baudrate`, `parity`... | Cisco IOS/XE, NX-OS. RETURN banner, setup dialog, `--More--`, config mode handled |
| Console server | `console_server`, `console_port`, `console_protocol` (telnet/ssh) | Cisco TS reverse telnet, Opengear (telnet 2000+N, SSH 3000+N) |

A FortiGate console left inside a `config` block is never exited automatically: `end` would
commit someone's unfinished edit and `abort` would discard it. netcheck stops and asks you to decide.

Credentials come from `NETCHECK_USERNAME` / `NETCHECK_PASSWORD` / `NETCHECK_SECRET` or an interactive prompt, and are never stored.

## Command profiles

`--profile quick` (default) collects what the change rules need, including `show running-config`.
`--profile full` adds more commands (`show interfaces`, ACLs, OSPF database, HSRP, ARP...).
Counters and timers in those outputs (packet counters, ACL hit counts, LSA ages, ARP ages) are
ignored by the diff; the raw output on disk is kept complete. Use the same profile for pre and post.

## Configuration changes and secret redaction

`show running-config` (FortiGate: `show`) is diffed by section: `interface Gi0/1`, `router ospf 1`,
`system interface > port1`; top-level lines are grouped (`global: ip route`). Volatile lines are
ignored: `Building configuration`, `Current configuration : N bytes`, `Last configuration change`,
`NVRAM config last updated`, `ntp clock-period`, NX-OS `!Time:`, FortiOS `#conf_file_ver`.

**Secrets are removed from every command's output before anything is written to disk**:
enable/username secrets and passwords, SNMP communities and v3 keys, TACACS+/RADIUS keys,
ISAKMP/IKEv2 pre-shared keys, key-strings, OSPF/BGP/NTP/HSRP authentication keys, line passwords,
`$n$` hashes, FortiOS `ENC` values, private keys and SNMP community names. Each one becomes
`<removed:1a2b3c4d>`: a keyed fingerprint (HMAC-SHA256) whose key is random per change and stays in
`snapshots/<change-id>/.netcheck-key`. A changed secret shows up as a changed line, but the report
cannot be used to recover or guess it. Tests check that no secret from the mock configs appears in
snapshots, `diff.json`, the terminal or the HTML report.

## Security checks

Run on the post snapshot and compared with pre: an issue **introduced by the change** keeps its
severity; an issue that was **already there** is reported as info, for follow-up.

| Check | Platforms | Severity |
|---|---|---|
| Trunk allows all VLANs | IOS, NX-OS | warning |
| Telnet on VTY lines / `feature telnet` | IOS, NX-OS | critical |
| SSH v1 allowed (`ip ssh version 2` missing) | IOS | warning |
| BPDU Guard missing on active access ports | IOS, NX-OS | warning |
| Access ports in use in VLAN 1 | IOS, NX-OS | warning |
| SNMP RW community | IOS, NX-OS | warning |
| `enable password` instead of `enable secret` | IOS | warning |
| `ip http server` | IOS | warning |
| Telnet / HTTP admin access on interfaces | FortiGate | critical / warning |

A met intent never hides a security finding: a risk introduced by a planned change is still a risk.

## Device roles

Each inventory device has an optional `role`: `switch` (default), `router` or `firewall`.
The role selects the command set in `commands.yaml`, so routers are not asked for
switch-only commands such as `show vlan brief` or `show interfaces switchport`.

```yaml
devices:
  - name: R1
    host: 192.0.2.1
    device_type: cisco_ios
    role: router
```

With `--serial`, pass `--role router` for a router on the console cable.

## `netcheck diff`

Compares pre and post for every device and explains each change in one sentence, with a
severity (critical / warning / info). Options:

| Option | Effect |
|---|---|
| `--min-severity warning` | hide info findings |
| `--details` | show the line diff for commands without a parser (e.g. `show ip protocols`) |
| `--intent intent.yaml` | classify changes as expected / unexpected, check end states |
| `--fail-on critical` | exit code 3 if any **unexpected** critical finding (for scripts) |

The result is also saved to `snapshots/<change-id>/diff.json`.

## Intent file: expected changes and end states

`intent.yaml` describes what the change should achieve. Each item is checked against the
**post** snapshot (end state), and the changes it explains are marked **expected**.
Anything else is **unexpected**, and a planned end state that is not met is a mismatch
("expected Gi0/1 status up, but it is down"). See `examples/intent.yaml`.

| Item | Fields (all optional) | `change:` |
|---|---|---|
| `interface: Gi0/5` | `status` (up/down/admin-down), `protocol`, `mode`, `access_vlan`, `native_vlan`, `trunk_vlans`, `trunk_vlans_added`, `description`, `ip_address` | added / removed |
| `vlan: 30` | `name` | added / removed |
| `route: 10.0.0.0/24` | `via`, `protocol` | added / removed |
| `neighbor: AP-1` (CDP/LLDP) | `interface`, `protocol` (cdp/lldp) | added / removed |
| `ospf_neighbor: 10.255.0.3` | `state` (default FULL), `interface` | removed |
| `bgp_peer: 10.0.12.2` | `state` (default Established) | removed |
| `routing_process: ospf 1` | `router_id` | added / removed |
| `finding: device` | `object` | any finding change, e.g. `reloaded` |

`field: status` + `value: up` is accepted as a long form of `status: up`. Every item takes a
`device` and an optional `note` (shown in the report). For an IOS upgrade, declare the
reload: `{device: R1, finding: device, change: reloaded}`.

Mismatch severity: critical when something that should be up/present is not (interface
status, neighbor, OSPF/BGP state, route); warning for configuration values.

When an item is met, it also explains every finding about the same object and its direct side
effects: for an interface, all its findings, its config section and the connected routes through
it; for a VLAN, its config (including NX-OS `vlan 1,10,40` lists). Routing-process items do **not**
claim the `router ...` config section, so an unplanned edit inside the process (a stray
`passive-interface`) stays visible; declare it with `{finding: config, object: "router ospf 1"}`.

In the report, an intent mismatch and the observed findings about the same thing are one row
(Planned / Before / After, with Before read from the pre snapshot); `diff.json` keeps them separate.

## HTML report

`netcheck report -c CHG-0042 --intent intent.yaml [--out file.html] [--title "..."]` writes one
self-contained HTML file (no external assets, prints cleanly): verdict, summary, planned end
state (pass/fail), unexpected changes (critical highlighted), expected changes, and devices
with connection mode, address and snapshot times.

## Legacy SSH (old IOS, IOSv, old ASA...)

Some devices only offer SHA-1 key exchange (`diffie-hellman-group14-sha1`,
`diffie-hellman-group-exchange-sha1`) and `ssh-rsa` host keys. Cisco **IOSv** is one of them.
netcheck then fails with:

```
device only offers legacy SHA-1 key exchange, use --legacy-ssh with paramiko<4
```

**paramiko 4 and later removed SHA-1 key exchange completely**, so `--legacy-ssh` cannot
re-enable it there. Use a separate virtualenv for legacy devices:

```bash
python -m venv .venv-legacy
. .venv-legacy/bin/activate               # Windows: .venv-legacy\Scripts\activate
pip install -e . "paramiko<4"
netcheck pre -c CHG-0042 -i inventories/lab.yaml --legacy-ssh
```

`--legacy-ssh` re-enables weak algorithms for the whole run (the warning is printed once).
Use it only for devices you cannot upgrade, on a trusted network (lab IOSv is the typical case).
