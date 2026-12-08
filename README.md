# netcheck

**Pre/post network change validation for on-site engineers.** Take a snapshot of your devices
before a change, make the change, take another one, and netcheck tells you, in plain language,
what changed, whether it was planned, and what broke. Works over **SSH, a console cable, or a
console server**, on Cisco IOS/IOS-XE, NX-OS and FortiGate.

![netcheck HTML report](docs/report.png)

*The HTML report for the bundled demo change (mock data): verdict first, then every planned end
state checked as Pass/Fail, then the unexpected changes.*

## Why

During a maintenance window you change a few lines of config, then run `show` commands and
eyeball the output, hoping you'd notice if something else moved. Usually you don't, until a user
calls: the access point on the next port lost power, an OSPF adjacency dropped because of a
`passive-interface` typo, someone added `telnet` to the WAN interface while "just checking".

netcheck replaces the eyeballing with a repeatable process:

1. **Before** the change, it collects the state of every device: interfaces, VLANs, trunks,
   spanning tree, CDP/LLDP neighbors, MAC table, routes, OSPF/BGP neighbors, running config.
2. **After** the change, it collects the same thing again.
3. It **compares** the two and explains each difference as one sentence with a severity:
   *"Gi0/7 went down (was up)"*, *"OSPF adjacency with 10.255.0.3 on Gi0/2 lost (was FULL)"*,
   *"Trunk Gi0/1 allowed VLANs added 30"*.
4. It checks the result against **what you planned** (the intent file): planned changes are
   marked *expected*, everything else is *unexpected*, and a planned end state that is not
   reached is a failure (*"expected Gi0/1 status up, but it is down"*).
5. It writes a **report** you can send to the client or your manager.

No AI and no guessing: every finding comes from deterministic rules you can read in
`src/netcheck/diff/rules.py`.

## How it works

```
 netcheck pre                 (you make the change)            netcheck post
      |                                                               |
      v                                                               v
 connect (SSH / console cable / console server)          same devices, same commands
 run show commands -> redact secrets -> save raw text + parsed JSON
      |                                                               |
      +--------------------------->  netcheck diff  <-----------------+
                                          |
                  normalize vendor output into one model (interfaces, VLANs, routes...)
                  run change rules  +  config diff by section  +  security checks
                  apply intent.yaml: expected / unexpected, end-state Pass/Fail
                                          |
                          terminal summary, diff.json, netcheck report (HTML)
```

* **Snapshots** live in `snapshots/<change-id>/<device>/<pre|post>/`: the raw output of each
  command, its parsed form (TextFSM / ntc-templates), and a metadata file (time, connection mode,
  device type, netcheck version). Raw output is always kept, so nothing is lost if a parser is
  missing; those commands are compared line by line instead.
* **Normalization** turns each vendor's output into one model, so the same rule ("an interface
  went down") works on IOS, NX-OS and FortiOS.
* **Rules** compare a field only when it was collected in *both* snapshots. A command that times
  out in post produces one "could not be compared" warning, never a fake "all VLANs deleted".
* **Secrets never reach the disk**: passwords, keys and SNMP communities are replaced before the
  output is saved (details below).
* **One failing device never stops the run**: it is marked failed and the next device is collected.

## Quick start (no devices needed)

The repository ships recorded output for five devices (an IOS core switch, an access switch on a
console cable, an IOSv router, a Nexus leaf and a FortiGate) and an intent file describing the change.

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

netcheck pre    -c CHG-0042 -i inventories/example.yaml --mock examples/mock
netcheck post   -c CHG-0042 -i inventories/example.yaml --mock examples/mock
netcheck diff   -c CHG-0042 --intent examples/intent.yaml
netcheck report -c CHG-0042 --intent examples/intent.yaml     # -> reports/CHG-0042.html
```

The demo change adds a guest Wi-Fi VLAN, a customer loopback, a backup VLAN and a firewall DMZ.
Most of it goes to plan, but netcheck catches what went wrong along the way (terminal excerpt):

```
+- R1 . cisco_ios . router . ssh (mock) -------------------------------------------------------+
| Severity    Intent      Area        Change                                                   |
|  CRITICAL   UNEXPECTED  intent      Intent not met: expected OSPF neighbor 10.255.0.3 state  |
|                                     FULL, but it is absent                                   |
|  CRITICAL   UNEXPECTED  ospf        OSPF adjacency with 10.255.0.3 on Gi0/2 lost (was FULL)  |
|  WARNING    UNEXPECTED  route       Route 10.30.0.0/24 now via 10.0.12.2 (was via 10.0.13.2),|
|                                     metric 2 -> 3                                            |
|  WARNING    UNEXPECTED  config      Config section 'router ospf 1' changed (+3 / -0 lines)   |
+------------------------------------------------------------ 2 critical . 4 warning . 6 info -+
```

* **R1**: the new loopback is fine, but a stray `passive-interface GigabitEthernet0/2` (visible in
  the config diff with `--details`) dropped the OSPF adjacency with R3 and rerouted traffic via R2.
* **SW-CORE-01**: the new VLAN and trunk are as planned, but the lobby AP on Gi0/7 went down
  (cable pulled during the work): interface down, CDP neighbor lost, MAC gone. The SNMP
  community was also changed, which is visible as a change without revealing either value.
* **FW-01**: the DMZ works, but `telnet` and `http` were added to the WAN interface's admin access:
  a new critical security finding.
* **LEAF-01**: everything is as planned, except that the new server port has no BPDU Guard,
  a security gap that this change introduced.
* **SW-ACCESS-03**: no change (a few pre-existing hardening gaps are listed as info).

## Using it on site

```bash
export NETCHECK_USERNAME=netops          # or leave unset and answer the prompt
export NETCHECK_PASSWORD=...             # credentials are never written anywhere

netcheck pre  -c CHG-1234 -i inventories/site.yaml      # before the change
#   ... make the change ...
netcheck post -c CHG-1234 -i inventories/site.yaml      # after the change
netcheck report -c CHG-1234 --intent intent.yaml
```

Plugged into a switch with a console cable, without an inventory file:

```bash
netcheck ports                                            # which COM port is my USB adapter?
netcheck pre -c CHG-1234 --serial COM3 --type cisco_ios --name SW-ACCESS-03
```

Through a console server (Cisco reverse telnet, Opengear...):

```bash
netcheck pre -c CHG-1234 --console-server 192.0.2.200 --console-port 2005 --name SW-DIST-02
```

### Inventory

```yaml
devices:
  - name: R1                     # SSH
    host: 192.0.2.1
    device_type: cisco_ios
    role: router                 # switch (default) / router / firewall: selects the command set
  - name: SW-ACCESS-03           # console cable
    serial_port: COM3            # /dev/ttyUSB0 on Linux
    baudrate: 9600
    device_type: cisco_ios
  - name: SW-DIST-02             # console server
    console_server: 192.0.2.200
    console_port: 2005
    console_protocol: telnet     # or ssh (Opengear 3000+N)
    device_type: cisco_ios
```

Credentials are rejected if you put them in an inventory. They come from `NETCHECK_USERNAME` /
`NETCHECK_PASSWORD` / `NETCHECK_SECRET` (and `NETCHECK_CS_USERNAME` / `NETCHECK_CS_PASSWORD` for
SSH console servers) or from a prompt. Console devices may have no login at all.

### Connection modes

| Connection | Inventory fields | What netcheck handles for you |
|---|---|---|
| SSH | `host`, optional `port` | any Netmiko platform; `--legacy-ssh` for SHA-1-only devices (below) |
| Console cable | `serial_port`, optional `baudrate`, `parity`... | "Press RETURN" banner, setup dialog, `--More--`, session left in config mode, no-login consoles, busy COM port ("close PuTTY first"), slow 9600 baud |
| Console server | `console_server`, `console_port`, `console_protocol` | same console recovery, device login, busy line |

A FortiGate console left inside a `config` block is never exited automatically: `end` would
commit someone's unfinished edit and `abort` would discard it. netcheck stops and asks you to decide.

### Commands

| Command | What it does |
|---|---|
| `netcheck ports` | list serial ports (find your console cable) |
| `netcheck pre` / `post` | take the snapshot (`-i` inventory, or `--serial` / `--console-server` quick mode; `--profile full`; `--mock` to replay files; `--force` to retake) |
| `netcheck diff` | explain every change in the terminal, save `diff.json` |
| `netcheck report` | write the self-contained HTML report |

Exit codes: `0` OK, `1` a device failed, `2` usage error, `3` `diff --fail-on` threshold reached.

## What netcheck detects

| Area | Examples |
|---|---|
| Interfaces | up/down, err-disabled, admin shutdown, line protocol, IP address, description |
| Switching | access <-> trunk, access VLAN, trunk allowed VLANs, native VLAN, VLAN added/removed/renamed |
| Spanning tree | root bridge changed for a VLAN, root port moved |
| Neighbors | CDP/LLDP neighbor appeared / disappeared |
| MAC table | MAC no longer seen on an access port, MAC moved to another port |
| Routing | route added/removed (default route = critical), next hop changed, ECMP path lost, OSPF adjacency lost, BGP peer down, routing process added/removed, router ID changed |
| Device | reload during the change, software version changed, chassis replaced |
| Configuration | every running-config section added / removed / changed, with +/- lines |
| Security (post state) | Telnet, SSH v1, trunk allowing all VLANs, missing BPDU Guard, user ports in VLAN 1, SNMP RW, `ip http server`, FortiGate Telnet/HTTP admin access |

Commands without a parser (e.g. `show ip protocols`) are compared as text, with timers and
counters masked, and labelled as such in the report.

## Reference

### Command profiles

`--profile quick` (default) collects what the change rules need, including `show running-config`.
`--profile full` adds more commands (`show interfaces`, ACLs, OSPF database, HSRP, ARP...).
Counters and timers in those outputs (packet counters, ACL hit counts, LSA ages, ARP ages) are
ignored by the diff; the raw output on disk is kept complete. Use the same profile for pre and post.

### Configuration changes and secret redaction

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

### Security checks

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

### Device roles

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

### `netcheck diff`

Compares pre and post for every device and explains each change in one sentence, with a
severity (critical / warning / info). Options:

| Option | Effect |
|---|---|
| `--min-severity warning` | hide info findings |
| `--details` | show the line diff for commands without a parser (e.g. `show ip protocols`) |
| `--intent intent.yaml` | classify changes as expected / unexpected, check end states |
| `--fail-on critical` | exit code 3 if any **unexpected** critical finding (for scripts) |

The result is also saved to `snapshots/<change-id>/diff.json`.

### Intent file: expected changes and end states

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

### HTML report

`netcheck report -c CHG-0042 --intent intent.yaml [--out file.html] [--title "..."]` writes one
self-contained HTML file (no external assets, prints cleanly): verdict, summary, planned end
state (pass/fail), unexpected changes (critical highlighted), expected changes, and devices
with connection mode, address and snapshot times.

### Legacy SSH (old IOS, IOSv, old ASA...)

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

## Project layout

```
src/netcheck/
  cli.py              Typer commands: ports, pre, post, diff, report
  connection/         one interface, connect(device) -> session
    ssh.py              Netmiko over SSH (+ legacy SHA-1 option)
    console.py          console cable: pyserial wake/recovery, then Netmiko serial
    console_server.py   telnet/SSH to a console line, then redispatch to the device driver
    mock.py             replay recorded output (demo and tests)
  inventory.py, credentials.py, commands.py
  snapshot.py         collect, redact, parse, save
  redact.py           secret removal (runs before anything is written)
  parsers.py          ntc-templates / TextFSM
  normalize/          vendor output -> common model (cisco_ios, cisco_nxos, fortinet, config)
  diff/               change rules, text diff, engine
  intent.py           expected vs unexpected, end-state checks
  security.py         post-change security checks
  terminal.py, report.py, data/report.html.j2
tests/                pytest, no devices needed
examples/             mock device output and the demo intent file
```

Adding a vendor means adding a normalizer (a dict of command -> handler) and its commands in
`commands.yaml`; the rules, intent, security checks and report do not change.

## Testing

```bash
pip install -e ".[dev]"
pytest
```

The suite runs without any device or network: SSH and serial connections are faked (including
console states such as the RETURN banner, config mode and a busy COM port), and parsing, rules,
intent, the report and redaction are tested on realistic recorded output. The redaction tests
plant secrets in the mock configurations and check that none of them appears in snapshots,
`diff.json`, terminal output or the HTML report.

## Limitations

* Devices are collected one after another (no parallel collection yet).
* Console cable support covers Cisco IOS/IOS-XE and (experimentally) NX-OS; a FortiGate console
  is reachable through a console server only.
* Only the global routing table is compared (VRFs are ignored for now).
* Snapshots contain real device output: keep the `snapshots/` folder private (it is git-ignored).

## License

MIT

