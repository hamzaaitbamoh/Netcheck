from netcheck.diff import Severity, compare_states
from netcheck.normalize.config import GLOBAL_PREFIX, parse_config, section_attrs

from .helpers import mock_state
from .test_rules import base

IOS = """Building configuration...

Current configuration : 1234 bytes
!
! Last configuration change at 10:00:00 CET Mon Dec 8 2026 by netops
! NVRAM config last updated at 10:00:00 CET Mon Dec 8 2026 by netops
!
version 15.2
hostname SW1
!
interface GigabitEthernet0/1
 description UPLINK
 switchport mode trunk
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 !
 address-family ipv4
  neighbor 10.0.0.2 activate
 exit-address-family
!
ip route 0.0.0.0 0.0.0.0 192.0.2.254
ip route 10.0.0.0 255.0.0.0 192.0.2.253
banner motd ^C
 Authorized access only
 ! not a separator
^C
ntp clock-period 36028797018963968
ntp server 192.0.2.123
end
"""


def test_ios_sections_and_volatile_lines():
    s = parse_config(IOS, "cisco_ios")
    assert s["interface GigabitEthernet0/1"] == [" description UPLINK", " switchport mode trunk"]
    assert "  neighbor 10.0.0.2 activate" in s["router bgp 65001"]  # indented '!' does not end the section
    assert s[GLOBAL_PREFIX + "ip route"] == ["ip route 0.0.0.0 0.0.0.0 192.0.2.254",
                                             "ip route 10.0.0.0 255.0.0.0 192.0.2.253"]
    assert " ! not a separator" in s["banner motd ^C"]
    assert s[GLOBAL_PREFIX + "ntp"] == ["ntp server 192.0.2.123"]  # clock-period dropped
    joined = "\n".join(line for lines in s.values() for line in lines)
    assert "Current configuration" not in joined and "Last configuration change" not in joined


def test_volatile_only_changes_produce_no_finding():
    pre, post = base(), base()
    pre.config = parse_config(IOS, "cisco_ios")
    post.config = parse_config(IOS.replace("1234 bytes", "1299 bytes").replace("10:00:00", "11:11:11")
                               .replace("36028797018963968", "36028797018963999"), "cisco_ios")
    assert [f for f in compare_states(pre, post) if f.category != "security"] == []


def test_config_section_findings():
    pre, post = base(), base()
    pre.config = parse_config(IOS, "cisco_ios")
    post.config = parse_config(IOS.replace(" description UPLINK\n", " description UPLINK-NEW\n")
                               .replace("ip route 10.0.0.0 255.0.0.0 192.0.2.253\n", "")
                               + "interface Loopback3\n ip address 10.10.10.10 255.255.255.255\n", "cisco_ios")
    by_key = {f.object: f for f in compare_states(pre, post)}
    gi = by_key["interface GigabitEthernet0/1"]
    assert gi.message == "Config section 'interface GigabitEthernet0/1' changed (+1 / -1 lines)"
    assert gi.details == ["-  description UPLINK", "+  description UPLINK-NEW"]
    assert gi.attrs == {"interface": "Gi0/1"} and gi.severity == Severity.INFO
    route = by_key[GLOBAL_PREFIX + "ip route"]
    assert route.message == "Global config 'ip route' changed (+0 / -1 lines)" and route.severity == Severity.WARNING
    assert by_key["interface Loopback3"].change == "added"


def test_fortinet_sections():
    fg = """#config-version=FGT60F-7.2.8-FW-build1639-240313:opmode=0:vdom=0
config system global
    set hostname "FW-01"
end
config system interface
    edit "port1"
        set ip 192.0.2.254 255.255.255.0
        set allowaccess ping https ssh
        config ipv6
            set ip6-mode static
        end
    next
    edit "port2"
        set vdom "root"
    next
end
"""
    s = parse_config(fg, "fortinet")
    assert s["system global"] == ['set hostname "FW-01"']
    assert s["system interface > port1"][:2] == ["set ip 192.0.2.254 255.255.255.0", "set allowaccess ping https ssh"]
    assert "set ip6-mode static" in s["system interface > port1"]
    assert section_attrs("system interface > port1", "fortinet") == {"interface": "port1"}


def test_section_attrs_ios():
    assert section_attrs("interface Loopback3", "cisco_ios") == {"interface": "Lo3"}
    assert section_attrs("vlan 30", "cisco_ios") == {"vlan": "30"}
    assert section_attrs("router ospf 1", "cisco_ios") == {"process": "ospf 1"}


def test_running_config_not_text_diffed_twice():
    s = mock_state("R1", "router", "post")
    assert "show running-config" not in s.unmodelled
    assert "router ospf 1" in s.config
    assert " passive-interface GigabitEthernet0/2" in s.config["router ospf 1"]
