from __future__ import annotations

import copy

import pytest

from netcheck.diff import Severity
from netcheck.normalize.config import parse_config
from netcheck.normalize.model import ALL_VLANS, DeviceState, Interface, Section
from netcheck.security import security_findings

BASE_CONFIG = """hostname SW1
ip ssh version 2
snmp-server community <removed:aaaa1111> RO 10
interface GigabitEthernet0/1
 switchport mode trunk
!
interface GigabitEthernet0/2
 switchport access vlan 10
 switchport mode access
 spanning-tree portfast
 spanning-tree bpduguard enable
!
line vty 0 4
 transport input ssh
!
"""


def state(config: str = BASE_CONFIG, platform: str = "cisco_ios") -> DeviceState:
    s = DeviceState(device="SW1", platform=platform,
                    sections={Section.CONFIG, Section.SWITCHPORT, Section.INTERFACES})
    s.interfaces = {
        "Gi0/1": Interface("Gi0/1", status="up", mode="trunk", trunk_vlans=frozenset({10, 20})),
        "Gi0/2": Interface("Gi0/2", status="up", mode="access", access_vlan=10),
    }
    s.config = parse_config(config, platform)
    return s


def run(pre: DeviceState, post: DeviceState):
    return list(security_findings(pre, post))


def test_clean_device_has_no_findings():
    assert run(state(), state()) == []


def test_new_issue_full_severity_existing_issue_info():
    pre = state()
    post = copy.deepcopy(pre)
    post.interfaces["Gi0/1"].trunk_vlans = ALL_VLANS
    [f] = run(pre, post)
    assert (f.object, f.change, f.severity) == ("trunk_all_vlans", "introduced", Severity.WARNING)
    assert f.message == "Trunk allows all VLANs: Gi0/1 (new in this change)"
    [f] = run(post, post)
    assert (f.change, f.severity) == ("existing", Severity.INFO)
    assert "already present before the change" in f.message


def test_empty_config_is_no_data_not_an_insecure_device():
    s = state()
    s.config = {}
    assert run(s, s) == []


def test_unknown_when_pre_lacks_data():
    pre = state()
    pre.sections = {Section.INTERFACES}
    post = state(BASE_CONFIG.replace("transport input ssh", "transport input telnet ssh"))
    [f] = run(pre, post)
    assert f.change == "present" and f.severity == Severity.CRITICAL


@pytest.mark.parametrize("old, new, check, severity", [
    ("transport input ssh", "transport input telnet ssh", "telnet_enabled", Severity.CRITICAL),
    ("transport input ssh", "transport input all", "telnet_enabled", Severity.CRITICAL),
    ("ip ssh version 2", "ip ssh version 1", "ssh_v1", Severity.WARNING),
    ("ip ssh version 2\n", "", "ssh_v1", Severity.WARNING),
    ("RO 10", "RW", "snmp_rw", Severity.WARNING),
    ("hostname SW1", "hostname SW1\nenable password 7 <removed:bbbb2222>", "enable_password", Severity.WARNING),
    ("hostname SW1", "hostname SW1\nip http server", "http_server", Severity.WARNING),
    (" spanning-tree bpduguard enable\n", "", "bpduguard_missing", Severity.WARNING),
])
def test_config_checks(old, new, check, severity):
    post = state(BASE_CONFIG.replace(old, new))
    [f] = run(state(), post)
    assert (f.object, f.severity, f.change) == (check, severity, "introduced")
    assert f.details[-1].startswith("Fix: ")


def test_global_bpduguard_default_satisfies_check():
    cfg = BASE_CONFIG.replace(" spanning-tree bpduguard enable\n", "") + "spanning-tree portfast bpduguard default\n"
    assert run(state(), state(cfg)) == []


def test_shutdown_and_unused_ports_ignored():
    post = state(BASE_CONFIG.replace(" spanning-tree bpduguard enable\n", ""))
    post.interfaces["Gi0/2"].status = "admin-down"
    assert run(state(), post) == []


def test_user_port_in_vlan1():
    post = state()
    post.interfaces["Gi0/2"].access_vlan = 1
    [f] = run(state(), post)
    assert f.object == "user_ports_vlan1" and "Gi0/2" in f.message
    post.interfaces["Gi0/2"].status = "down"  # not in use -> not a user port
    assert run(state(), post) == []


def test_nxos_feature_telnet_and_edge_default():
    nx = "feature telnet\nspanning-tree port type edge bpduguard default\ninterface Ethernet1/2\n  switchport access vlan 10\n"
    s = state(nx, "cisco_nxos")
    s.interfaces = {"Eth1/2": Interface("Eth1/2", status="up", mode="access", access_vlan=10)}
    pre = copy.deepcopy(s)
    pre.config = parse_config("", "cisco_nxos")
    checks = {f.object for f in run(pre, s)}
    assert checks == {"telnet_enabled"}  # bpduguard satisfied by the global default


FORTI = """config system interface
    edit "wan1"
        set allowaccess ping https ssh{extra}
    next
end
"""


def test_fortigate_admin_access():
    pre = state(FORTI.format(extra=""), "fortinet")
    post = state(FORTI.format(extra=" http telnet"), "fortinet")
    found = {f.object: f for f in run(pre, post)}
    assert found["forti_telnet"].severity == Severity.CRITICAL and "wan1" in found["forti_telnet"].message
    assert found["forti_http"].severity == Severity.WARNING
    assert "https" not in found["forti_http"].attrs["items"]  # 'https' must not count as 'http'


def test_cisco_checks_do_not_run_on_fortigate():
    s = state(FORTI.format(extra=""), "fortinet")
    s.interfaces["Gi0/1"].trunk_vlans = ALL_VLANS
    assert run(s, s) == []
