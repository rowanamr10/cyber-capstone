"""Step 2.2 - one parser per log source -> unified event (schemas/event.schema.json, SRS M05-04).

Each parse_* function takes ONE raw line and returns a dict in the unified shape
(without event_id; normalize.py adds it), or None if the line is not understood.
Lines that fail go to the dead-letter list instead of crashing the pipeline.
"""
import json
import re
from datetime import datetime, timezone

DEFAULT_YEAR = 2026  # Linux syslog lines have no year


def _event(ts, source_type, event_type, host_id, raw, src_ip=None, dst_ip=None,
           user=None, process=None, domain=None, mitre_hint=None, exercise_run_id=None):
    return {
        "timestamp_utc": ts,
        "source_type": source_type,
        "event_type": event_type,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "host_id": host_id,
        "user": user,
        "process": process,
        "domain": domain,
        "mitre_hint": mitre_hint,
        "exercise_run_id": exercise_run_id,
        "raw_log": raw,
    }


def _iso(dt):
    return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- FortiGate (key=value) ----------
_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def parse_fortigate(line):
    kv = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in _KV.finditer(line)}
    if "date" not in kv or "time" not in kv or "action" not in kv:
        return None
    ts = _iso(datetime.strptime(f"{kv['date']} {kv['time']}", "%Y-%m-%d %H:%M:%S"))
    action = kv["action"]
    is_dns = kv.get("subtype") == "dns" or kv.get("dstport") == "53"
    event_type = "dns_query" if is_dns else ("fw_deny" if action in ("deny", "block") else "fw_allow")
    return _event(ts, "fortigate", event_type, kv.get("devname", "FGT"), line,
                  src_ip=kv.get("srcip"), dst_ip=kv.get("dstip"), domain=kv.get("qname"))


# ---------- Cisco ASA (%ASA-x-NNNNNN) ----------
_ASA = re.compile(r"^(\w{3} \d{1,2} \d{4} \d{2}:\d{2}:\d{2}) (\S+) : %ASA-\d-(\d{6}): (.*)$")
_ASA_IPS = re.compile(r"(?:outside|inside):(\d+\.\d+\.\d+\.\d+)/\d+")


def parse_cisco_asa(line):
    m = _ASA.match(line)
    if not m:
        return None
    ts = _iso(datetime.strptime(m.group(1), "%b %d %Y %H:%M:%S"))
    msg_id, text = m.group(3), m.group(4)
    ips = _ASA_IPS.findall(text)
    event_type = {"106023": "fw_deny", "302013": "fw_conn_built"}.get(msg_id, f"asa_{msg_id}")
    return _event(ts, "cisco_asa", event_type, m.group(2), line,
                  src_ip=ips[0] if ips else None, dst_ip=ips[-1] if len(ips) > 1 else None)


# ---------- Windows Security events (JSON lines, e.g. exported by Wazuh/Winlogbeat) ----------
_WIN_TYPES = {
    4624: ("logon_success", None),
    4625: ("logon_failed", "T1110"),
    4769: ("kerberos_tgs", None),
    4688: ("process_create", None),
}


def parse_windows(line):
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        return None
    eid = e.get("EventID")
    if eid not in _WIN_TYPES or "TimeCreated" not in e or "Computer" not in e:
        return None
    event_type, hint = _WIN_TYPES[eid]
    if eid == 4769 and e.get("TicketEncryptionType") == "0x17":  # RC4 ticket = Kerberoasting sign
        hint = "T1558.003"
    user = e.get("TargetUserName") or e.get("SubjectUserName")
    return _event(e["TimeCreated"], "windows", event_type, e["Computer"], line,
                  src_ip=e.get("IpAddress"), user=user, process=e.get("NewProcessName"),
                  mitre_hint=hint)


# ---------- Linux syslog / auth.log (sshd, sudo, arpwatch) ----------
_SYSLOG = re.compile(r"^(\w{3} +\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) (\w+)(?:\[\d+\])?: +(.*)$")
_SSH = re.compile(r"(Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
_SUDO = re.compile(r"^(\S+) : .*COMMAND=(.*)$")
_ARP = re.compile(r"changed ethernet address (\S+) (\S+) \((\S+)\)")
_CRONTAB = re.compile(r"^\((\S+)\) REPLACE \(")


def parse_linux_auth(line, year=DEFAULT_YEAR):
    m = _SYSLOG.match(line)
    if not m:
        return None
    ts = _iso(datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S"))
    host, prog, msg = m.group(2), m.group(3), m.group(4)
    if prog == "sshd":
        s = _SSH.search(msg)
        if not s:
            return None
        failed = s.group(1) == "Failed"
        return _event(ts, "linux", "ssh_failed" if failed else "ssh_success", host, line,
                      src_ip=s.group(3), user=s.group(2), process="sshd",
                      mitre_hint="T1110" if failed else None)
    if prog == "sudo":
        s = _SUDO.search(msg)
        if not s:
            return None
        return _event(ts, "linux", "sudo", host, line, user=s.group(1),
                      process=s.group(2).strip(), mitre_hint="T1548.003")
    if prog == "crontab":  # a saved crontab, seen in syslog on hosts without auditd (containers)
        s = _CRONTAB.search(msg)
        if not s:
            return None
        return _event(ts, "linux", "cron_change", host, line, user=s.group(1), process="crontab",
                      mitre_hint="T1053.003")
    if prog == "arpwatch":  # gateway IP now answers from a new MAC = ARP cache poisoning sign
        s = _ARP.search(msg)
        if not s:
            return None
        return _event(ts, "linux", "arp_change", host, line, dst_ip=s.group(1),
                      process=f"new_mac={s.group(2)} old_mac={s.group(3)}", mitre_hint="T1557.002")
    return None


# ---------- Linux auditd ----------
_AUDIT = re.compile(r"msg=audit\((\d+)\.\d+:\d+\)")
_AUDIT_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_AUDIT_KEYS = {"cron_change": ("cron_change", "T1053.003")}


def parse_linux_audit(line, host="app-srv01"):
    m = _AUDIT.search(line)
    if not m:
        return None
    kv = {k.group(1): (k.group(3) if k.group(3) is not None else k.group(2)) for k in _AUDIT_KV.finditer(line)}
    ts = datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    event_type, hint = _AUDIT_KEYS.get(kv.get("key"), ("audit_" + kv.get("type", "event").lower(), None))
    return _event(ts, "linux", event_type, host, line,
                  user=kv.get("auid"), process=kv.get("exe"), mitre_hint=hint)


PARSERS = {
    "fortigate.txt": parse_fortigate,
    "cisco_asa.txt": parse_cisco_asa,
    "windows_security.jsonl": parse_windows,
    "linux_auth.txt": parse_linux_auth,
    "linux_audit.txt": parse_linux_audit,
}
