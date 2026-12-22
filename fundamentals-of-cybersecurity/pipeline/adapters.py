"""Step 2.8 - vendor drivers (SRS M07-01).

The playbooks only say WHAT to do (block_ip, isolate_host, disable_account). Each driver knows HOW on one
product, so adding a vendor never changes detection or policy code.

FortiGate is sent over HTTP (to our mock FortiGate in the lab). Cisco ASA, Linux and Windows commands are
recorded, not run: the lab has no real devices.
Targets are validated by pipeline/soar.py BEFORE they reach a driver, because they come from log files.
"""
import json
import urllib.request


class FortiGate:
    """FortiOS REST API, monitor/user/banned (the ban expires on the firewall by itself)."""

    name = "fortigate"

    def __init__(self, base_url=None, token=None):
        self.base_url, self.token = base_url, token

    def block_ip(self, ip, ttl_s):
        return [f'POST /api/v2/monitor/user/banned/add_users/ {json.dumps({"ip_addresses": [ip], "expiry": ttl_s})}']

    def unblock_ip(self, ip):
        return [f'POST /api/v2/monitor/user/banned/clear_users/ {json.dumps({"ip_addresses": [ip]})}']

    def run(self, command):
        """Send one command. Returns True if it was really sent; raises OSError if the firewall fails."""
        if not self.base_url:
            return False
        method, path, body = command.split(" ", 2)
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.base_url + path, body.encode(), headers, method=method)
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
        direct.open(request, timeout=5).close()
        return True


class Recorded:
    """A driver whose commands are only written to the audit trail."""

    def run(self, command):
        return False


class CiscoASA(Recorded):
    name = "cisco_asa"

    def block_ip(self, ip, ttl_s):
        return [f"shun {ip}"]

    def unblock_ip(self, ip):
        return [f"no shun {ip}"]


class Linux(Recorded):
    name = "linux"

    def disable_account(self, user):
        return [f"sudo usermod --lock --expiredate 1 {user}"]

    def enable_account(self, user):
        return [f"sudo usermod --unlock --expiredate '' {user}"]

    def isolate_host(self, management_ip):
        # The management rule is added before the drop rule, so we never lock ourselves out.
        commands = ["sudo nft add table inet blue_isolate"]
        for chain, hook, side in (("in", "input", "saddr"), ("out", "output", "daddr")):
            commands += [f"sudo nft add chain inet blue_isolate {chain} '{{ type filter hook {hook} priority -10; }}'",
                         f"sudo nft add rule inet blue_isolate {chain} ip {side} {management_ip} accept",
                         f"sudo nft add rule inet blue_isolate {chain} drop"]
        return commands

    def restore_host(self, management_ip):
        return ["sudo nft delete table inet blue_isolate"]


class Windows(Recorded):
    name = "windows"

    def disable_account(self, user):
        return [f"Disable-ADAccount -Identity '{user}'"]

    def enable_account(self, user):
        return [f"Enable-ADAccount -Identity '{user}'"]

    def isolate_host(self, management_ip):
        return [f"New-NetFirewallRule -DisplayName BlueMgmt -Direction Inbound -RemoteAddress {management_ip} -Action Allow",
                "Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Block"]

    def restore_host(self, management_ip):
        return ["Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow",
                "Remove-NetFirewallRule -DisplayName BlueMgmt"]


def default_drivers(fortigate_url=None, token=None):
    """firewalls: every perimeter device gets network actions. hosts: one driver per operating system."""
    return {"firewalls": [FortiGate(fortigate_url, token), CiscoASA()],
            "hosts": {"linux": Linux(), "windows": Windows()}}
