"""Step 2.4 - deterministic correlation rules for known attacks (SRS M06-01).

Every alert carries its evidence (event ids + plain-language reason), never just a score (M06-03).
Thresholds are constants at the top so the sensitivity trade-off can be shown later.
"""
from datetime import datetime, timedelta
from pathlib import Path

from pipeline.normalize import load_asset_map

_ASSETS = Path(__file__).resolve().parents[2] / "shared" / "mock" / "assets.json"
ASSET_BY_IP = load_asset_map(_ASSETS)

SPRAY_MIN_USERS, SPRAY_WINDOW_S = 10, 120   # T1110.003
BRUTE_MIN_FAILS, BRUTE_WINDOW_S = 10, 60    # T1110.001
KERB_MIN_RC4, KERB_WINDOW_S = 3, 60         # T1558.003
CRON_AFTER_SHELL_S = 120                    # T1053.003 right after a root shell
SHELLS = ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash")


def _t(ev):
    return datetime.strptime(ev["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ")


def _alert(rule_id, mitre, evidence, reason):
    first, last = evidence[0], evidence[-1]
    return {"rule_id": rule_id, "mitre_technique_id": mitre, "timestamp_utc": last["timestamp_utc"],
            "first_seen_utc": first["timestamp_utc"], "host_id": last["host_id"], "src_ip": last.get("src_ip"),
            "user": last.get("user"), "evidence_event_ids": [e["event_id"] for e in evidence],
            "explanation": reason, "source": "rule"}


def _burst(events, key, window_s):
    """Group events by key (e.g. src_ip) and yield every sliding window's list of events."""
    groups = {}
    for ev in events:
        groups.setdefault(ev[key], []).append(ev)
    for k, evs in groups.items():
        start = 0
        for end in range(len(evs)):
            while _t(evs[end]) - _t(evs[start]) > timedelta(seconds=window_s):
                start += 1
            yield k, evs[start:end + 1]


def _best_burst(events, key, window_s, ok):
    """Return one alert-worthy (largest) window per key, so one attack = one alert."""
    best = {}
    for k, win in _burst(events, key, window_s):
        if ok(win) and len(win) > len(best.get(k, [])):
            best[k] = win
    return best


def rule_password_spray(events):
    fails = [e for e in events if e["event_type"] == "logon_failed" and e["src_ip"]]
    best = _best_burst(fails, "src_ip", SPRAY_WINDOW_S, lambda w: len({e["user"] for e in w}) >= SPRAY_MIN_USERS)
    return [_alert("SPRAY-01", "T1110.003", w,
                   f"{len(w)} failed logons from {ip} against {len({e['user'] for e in w})} different accounts "
                   f"in {int((_t(w[-1]) - _t(w[0])).total_seconds())} s (Event ID 4625); threshold is "
                   f"{SPRAY_MIN_USERS} accounts in {SPRAY_WINDOW_S} s. One source trying many users = spraying.")
            for ip, w in best.items()]


def rule_ssh_brute(events):
    fails = [e for e in events if e["event_type"] == "ssh_failed" and e["src_ip"]]
    best = _best_burst(fails, "src_ip", BRUTE_WINDOW_S, lambda w: len(w) >= BRUTE_MIN_FAILS)
    return [_alert("SSH-BRUTE-01", "T1110.001", w,
                   f"{len(w)} failed SSH passwords from {ip} on {w[-1]['host_id']} in "
                   f"{int((_t(w[-1]) - _t(w[0])).total_seconds())} s (auth.log); threshold is "
                   f"{BRUTE_MIN_FAILS} in {BRUTE_WINDOW_S} s.")
            for ip, w in best.items()]


def rule_kerberoasting(events):
    rc4 = [e for e in events if e["event_type"] == "kerberos_tgs" and e["mitre_hint"] == "T1558.003" and e["src_ip"]]
    best = _best_burst(rc4, "src_ip", KERB_WINDOW_S, lambda w: len(w) >= KERB_MIN_RC4)
    return [_alert("KERB-RC4-01", "T1558.003", w,
                   f"{len(w)} Kerberos service tickets with RC4 encryption (Event ID 4769, type 0x17) requested "
                   f"from {ip} in {int((_t(w[-1]) - _t(w[0])).total_seconds())} s; normal tickets here use AES. "
                   f"Many RC4 tickets at once = offline password cracking (Kerberoasting).")
            for ip, w in best.items()]


def rule_arp_poisoning(events):
    alerts = []
    for e in events:
        if e["event_type"] == "arp_change":
            alert = _alert("ARP-01", "T1557.002", [e],
                           f"arpwatch saw IP {e['dst_ip']} change MAC address ({e['process']}). "
                           f"A gateway answering from a new MAC = ARP cache poisoning / man-in-the-middle.")
            # The target is the asset whose address was taken over, not the sensor that saw it.
            alert["host_id"] = ASSET_BY_IP.get(e["dst_ip"], e["host_id"])
            alerts.append(alert)
    return alerts


def rule_sudo_shell_then_cron(events):
    alerts, shells = [], []
    for e in events:
        if e["event_type"] == "sudo" and (e["process"] or "").startswith(SHELLS):
            shells.append(e)
            alerts.append(_alert("SUDO-SHELL-01", "T1548.003", [e],
                                 f"User {e['user']} opened a root shell with sudo ({e['process']}) on {e['host_id']}. "
                                 f"Admins normally run single commands, not a full root shell."))
        elif e["event_type"] == "cron_change":
            recent = [s for s in shells if s["host_id"] == e["host_id"]
                      and timedelta(0) <= _t(e) - _t(s) <= timedelta(seconds=CRON_AFTER_SHELL_S)]
            if recent:
                alerts.append(_alert("CRON-PERSIST-01", "T1053.003", [recent[-1], e],
                                     f"crontab changed on {e['host_id']} (auditd key cron_change, auid {e['user']}) "
                                     f"{int((_t(e) - _t(recent[-1])).total_seconds())} s after a sudo root shell. "
                                     f"Cron edit right after privilege escalation = persistence."))
    return alerts


RULES = [rule_password_spray, rule_ssh_brute, rule_kerberoasting, rule_arp_poisoning, rule_sudo_shell_then_cron]


def run_rules(events):
    alerts = [a for rule in RULES for a in rule(events)]
    return sorted(alerts, key=lambda a: a["timestamp_utc"])
