"""Step 2.3 - attack + benign log simulator (lab choice: Docker + replayed logs).

Writes raw logs in the REAL vendor formats (same files as samples/raw/) so the parsers are
exercised exactly as with real devices, plus ground_truth.json saying when each attack ran and which events belong to it
("match" = the attacker's indicators, e.g. its source IP), used for labelling in Step 2.4.

Three multi-stage scenarios (handout: network, Windows/AD, Linux):
  S1 network : ARP cache poisoning (T1557.002) -> DNS tunnelling (T1071.004)
  S2 Windows : password spraying (T1110.003)   -> Kerberoasting (T1558.003)
  S3 Linux   : SSH brute force (T1110.001)     -> sudo escalation (T1548.003) -> cron persistence (T1053.003)

Benign traffic includes "noisy but normal" activity on purpose (typo logons, admin sudo,
legit cron edits, long CDN domain names) so false positives can be measured later.
"""
import json
import random
import string
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATTACKER = "10.10.0.66"
GATEWAY = "10.10.0.1"
DC = "dc01.corp.lab.local"
LNX = "app-srv01"
WORKSTATIONS = [f"10.10.0.{i}" for i in range(30, 40)]
USERS = ["alice", "bob", "carol", "dave", "eve", "frank", "grace", "heidi", "ivan", "judy",
         "mallory", "nina", "oscar", "peggy", "rupert", "sybil", "trent", "victor", "walter", "zoe"]
SERVICES = ["svc_sql", "svc_web", "svc_backup", "svc_iis"]
GOOD_DOMAINS = ["www.lab.local", "mail.lab.local", "updates.lab-vendor.test", "intranet.corp.lab.local",
                "time.lab.local", "api.lab.local"]
START = datetime(2026, 12, 20, 9, 0, 0, tzinfo=timezone.utc)

# How the attacker behaves. NORMAL is what the models are trained on. DRIFT is the same attacks
# changed afterwards (slower, shorter names, new source) to test unseen behaviour (E02-01).
NORMAL = {"attacker": ATTACKER, "spray_gap": 3, "kerb_gap": 2, "tunnel_gap": 2, "tunnel_label": 40, "brute_gap": 2}
DRIFT = {"attacker": "10.10.0.77", "spray_gap": 25, "kerb_gap": 90, "tunnel_gap": 15, "tunnel_label": 16,
         "brute_gap": 12}


class Logs:
    """Collects (timestamp, line) per output file, then writes them sorted by time."""

    def __init__(self):
        self.files = {n: [] for n in ["fortigate.txt", "cisco_asa.txt", "windows_security.jsonl",
                                      "linux_auth.txt", "linux_audit.txt"]}

    # --- one helper per vendor format ---
    def fgt_traffic(self, t, src, dst, port, action):
        self.files["fortigate.txt"].append((t, f'date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="fgt01" '
            f'logid="0000000013" type="traffic" subtype="forward" srcip={src} dstip={dst} dstport={port} '
            f'proto=6 action="{action}"'))

    def fgt_dns(self, t, src, qname):
        self.files["fortigate.txt"].append((t, f'date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="fgt01" '
            f'logid="1501054802" type="utm" subtype="dns" srcip={src} dstip=10.10.0.53 dstport=53 '
            f'qname="{qname}" action="pass"'))

    def asa(self, t, msg_id, text):
        self.files["cisco_asa.txt"].append((t, f"{t:%b %d %Y %H:%M:%S} ASA-LAB : %ASA-{4 if msg_id == '106023' else 6}-{msg_id}: {text}"))

    def win(self, t, **fields):
        self.files["windows_security.jsonl"].append((t, json.dumps({"TimeCreated": f"{t:%Y-%m-%dT%H:%M:%SZ}", **fields})))

    def syslog(self, t, prog, msg, host=LNX):
        self.files["linux_auth.txt"].append((t, f"{t:%b} {t.day:2d} {t:%H:%M:%S} {host} {prog}: {msg}"))

    def audit(self, t, auid, exe, key, comm):
        self.files["linux_audit.txt"].append((t, f'type=SYSCALL msg=audit({int(t.timestamp())}.{t.microsecond // 1000:03d}:{random.randint(100, 9999)}): '
            f'arch=c000003e syscall=257 success=yes exit=3 uid=0 auid={auid} comm="{comm}" exe="{exe}" key="{key}"'))

    def write(self, out_dir):
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        for name, rows in self.files.items():
            rows.sort(key=lambda r: r[0])
            (out / name).write_text("".join(line + "\n" for _, line in rows), encoding="utf-8")


def _rand_label(n):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def benign(logs, minutes):
    """Normal office activity + noisy-but-normal events across the whole window."""
    for m in range(minutes):
        base = START + timedelta(minutes=m)
        for _ in range(random.randint(3, 6)):
            t = base + timedelta(seconds=random.randint(0, 59))
            ws, user = random.choice(WORKSTATIONS), random.choice(USERS)
            kind = random.random()
            if kind < 0.30:
                logs.fgt_dns(t, ws, random.choice(GOOD_DOMAINS))
            elif kind < 0.40:  # noisy-normal: long CDN names look a bit like tunnelling
                logs.fgt_dns(t, ws, f"{_rand_label(12)}.cdn.lab-vendor.test")
            elif kind < 0.55:
                logs.fgt_traffic(t, ws, "10.10.0.20", random.choice([80, 443]), "accept")
            elif kind < 0.65:
                logs.asa(t, "302013", f"Built inbound TCP connection {random.randint(1000, 9999)} for "
                         f"outside:{ws}/{random.randint(40000, 60000)} ({ws}/0) to inside:10.10.0.20/443 (10.10.0.20/443)")
            elif kind < 0.80:
                logs.win(t, EventID=4624, Computer=DC, TargetUserName=user, IpAddress=ws, LogonType=3)
            elif kind < 0.85:  # noisy-normal: typo then success
                logs.win(t, EventID=4625, Computer=DC, TargetUserName=user, IpAddress=ws, LogonType=3)
                logs.win(t + timedelta(seconds=4), EventID=4624, Computer=DC, TargetUserName=user, IpAddress=ws, LogonType=3)
            elif kind < 0.92:  # normal Kerberos service tickets use AES (0x12), not RC4
                logs.win(t, EventID=4769, Computer=DC, TargetUserName=user, ServiceName=random.choice(SERVICES),
                         TicketEncryptionType="0x12", IpAddress=ws)
            else:
                logs.win(t, EventID=4688, Computer="ws01.corp.lab.local", SubjectUserName=user,
                         NewProcessName=random.choice(["C:\\Windows\\explorer.exe", "C:\\Program Files\\Office\\winword.exe"]))
        if m % 10 == 0:  # admin works on the Linux server
            t = base + timedelta(seconds=random.randint(0, 59))
            logs.syslog(t, f"sshd[{random.randint(1000, 9999)}]", "Accepted publickey for admin from 10.10.0.30 port 50000 ssh2")
            logs.syslog(t + timedelta(seconds=20), "sudo", "   admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/apt update")
        if m % 25 == 0:  # noisy-normal: legit cron change by admin (auid 1000)
            logs.audit(base + timedelta(seconds=30), 1000, "/usr/bin/crontab", "cron_change", "crontab")


def scenario_network(logs, start, run_id, v):
    t = start
    logs.syslog(t, "arpwatch", f"changed ethernet address {GATEWAY} de:ad:be:ef:00:66 (00:0c:29:aa:bb:01) eth0")
    victim = "10.10.0.31"
    tunnel_start = t + timedelta(seconds=30)
    for i in range(60):  # DNS tunnelling: many high-entropy subdomains to one zone
        logs.fgt_dns(tunnel_start + timedelta(seconds=i * v["tunnel_gap"]), victim,
                     f"{_rand_label(v['tunnel_label'])}.t.exfil-lab.test")
    end = tunnel_start + timedelta(seconds=60 * v["tunnel_gap"])
    return {"exercise_run_id": run_id, "scenario": "S1_network", "attacker_ip": v["attacker"], "target_asset": "AST-FW-01",
            "stages": [{"mitre": "T1557.002", "start": t, "end": t + timedelta(seconds=5),
                        "match": {"event_type": "arp_change"}},
                       {"mitre": "T1071.004", "start": tunnel_start, "end": end,
                        "match": {"src_ip": victim, "domain_suffix": ".t.exfil-lab.test"}}]}


def scenario_windows(logs, start, run_id, v):
    t, attacker = start, v["attacker"]
    for i, user in enumerate(USERS):  # password spraying: one password, many users
        logs.win(t + timedelta(seconds=i * v["spray_gap"]), EventID=4625, Computer=DC, TargetUserName=user,
                 IpAddress=attacker, LogonType=3)
    spray_end = t + timedelta(seconds=len(USERS) * v["spray_gap"])
    logs.win(spray_end, EventID=4624, Computer=DC, TargetUserName="judy", IpAddress=attacker, LogonType=3)
    kerb = spray_end + timedelta(seconds=20)
    for i, svc in enumerate(SERVICES):  # Kerberoasting: RC4 tickets for every service account
        logs.win(kerb + timedelta(seconds=i * v["kerb_gap"]), EventID=4769, Computer=DC, TargetUserName="judy",
                 ServiceName=svc, TicketEncryptionType="0x17", IpAddress=attacker)
    return {"exercise_run_id": run_id, "scenario": "S2_windows_ad", "attacker_ip": attacker, "target_asset": "AST-DC-01",
            "stages": [{"mitre": "T1110.003", "start": t, "end": spray_end, "match": {"src_ip": attacker}},
                       {"mitre": "T1558.003", "start": kerb,
                        "end": kerb + timedelta(seconds=len(SERVICES) * v["kerb_gap"] + 2),
                        "match": {"src_ip": attacker}}]}


def scenario_linux(logs, start, run_id, v):
    t, attacker = start, v["attacker"]
    for i in range(30):  # SSH brute force
        at = t + timedelta(seconds=i * v["brute_gap"])
        logs.asa(at, "302013", f"Built inbound TCP connection {5000 + i} for "
                 f"outside:{attacker}/{51000 + i} ({attacker}/{51000 + i}) to inside:10.10.0.20/22 (10.10.0.20/22)")
        logs.syslog(at, f"sshd[{3000 + i}]",
                    f"Failed password for {random.choice(['root', 'admin', 'deploy'])} from {attacker} port {51000 + i} ssh2")
    brute_end = t + timedelta(seconds=30 * v["brute_gap"])
    logs.syslog(brute_end, "sshd[3100]", f"Accepted password for deploy from {attacker} port 51100 ssh2")
    esc = brute_end + timedelta(seconds=15)
    logs.syslog(esc, "sudo", "  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
    pers = esc + timedelta(seconds=20)
    logs.audit(pers, 1001, "/usr/bin/crontab", "cron_change", "crontab")
    return {"exercise_run_id": run_id, "scenario": "S3_linux", "attacker_ip": attacker, "target_asset": "AST-LNX-01",
            "stages": [{"mitre": "T1110.001", "start": t, "end": brute_end, "match": {"src_ip": attacker}},
                       {"mitre": "T1548.003", "start": esc, "end": esc + timedelta(seconds=1),
                        "match": {"event_type": "sudo", "user": "deploy"}},
                       {"mitre": "T1053.003", "start": pers, "end": pers + timedelta(seconds=1),
                        "match": {"event_type": "cron_change", "user": "1001"}}]}


SCENARIOS = {"network": (scenario_network, 30), "windows": (scenario_windows, 60), "linux": (scenario_linux, 90)}


def simulate(out_dir, seed=1, minutes=120, attacks=("network", "windows", "linux"), variant=NORMAL):
    """Write raw logs + ground_truth.json into out_dir. Same seed -> same output."""
    random.seed(seed)
    logs = Logs()
    benign(logs, minutes)
    truth = []
    for name in attacks:
        fn, at_minute = SCENARIOS[name]
        run_id = str(uuid.UUID(int=random.getrandbits(128), version=4))
        truth.append(fn(logs, START + timedelta(minutes=at_minute), run_id, variant))
    logs.write(out_dir)
    for run in truth:
        for st in run["stages"]:
            st["start"] = f"{st['start']:%Y-%m-%dT%H:%M:%SZ}"
            st["end"] = f"{st['end']:%Y-%m-%dT%H:%M:%SZ}"
    Path(out_dir, "ground_truth.json").write_text(json.dumps(truth, indent=2), encoding="utf-8")
    return truth
