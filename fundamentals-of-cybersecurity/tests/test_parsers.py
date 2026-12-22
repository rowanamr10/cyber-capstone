"""Step 2.2 tests: every parser outputs the unified event; bad lines go to dead-letter."""
from pathlib import Path

from pipeline import parsers
from pipeline.normalize import normalize_dir, validate_event

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT.parent / "shared" / "mock" / "assets.json"


def test_fortigate_deny():
    line = 'date=2026-12-20 time=10:00:05 devname="fgt01" srcip=10.10.0.66 dstip=10.10.0.5 dstport=445 action="deny"'
    e = parsers.parse_fortigate(line)
    assert e["event_type"] == "fw_deny" and e["src_ip"] == "10.10.0.66" and e["timestamp_utc"] == "2026-12-20T10:00:05Z"


def test_cisco_asa_deny():
    line = 'Dec 20 2026 10:00:07 ASA-LAB : %ASA-4-106023: Deny tcp src outside:10.10.0.66/51516 dst inside:10.10.0.5/88 by access-group "X"'
    e = parsers.parse_cisco_asa(line)
    assert e["event_type"] == "fw_deny" and e["src_ip"] == "10.10.0.66" and e["dst_ip"] == "10.10.0.5"


def test_windows_rc4_tgs_is_kerberoasting_hint():
    line = '{"TimeCreated": "2026-12-20T10:01:09Z", "EventID": 4769, "Computer": "dc01", "TargetUserName": "alice", "TicketEncryptionType": "0x17"}'
    assert parsers.parse_windows(line)["mitre_hint"] == "T1558.003"


def test_linux_ssh_failed_and_sudo():
    f = parsers.parse_linux_auth("Dec 20 10:02:00 app-srv01 sshd[1]: Failed password for root from 10.10.0.66 port 1 ssh2")
    s = parsers.parse_linux_auth("Dec 20 10:02:10 app-srv01 sudo:   deploy : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash")
    assert f["event_type"] == "ssh_failed" and f["user"] == "root"
    assert s["event_type"] == "sudo" and s["mitre_hint"] == "T1548.003"


def test_auditd_cron_change():
    e = parsers.parse_linux_audit('type=SYSCALL msg=audit(1797760935.123:501): auid=1001 exe="/usr/bin/crontab" key="cron_change"')
    assert e["event_type"] == "cron_change" and e["mitre_hint"] == "T1053.003"


def test_garbage_returns_none():
    for p in parsers.PARSERS.values():
        assert p("this is not a log line") is None


def test_normalize_samples_all_valid_and_mapped_to_assets():
    events, dead = normalize_dir(ROOT / "samples" / "raw", ASSETS)
    assert len(events) == 12 and dead == []
    assert all(validate_event(e) == [] for e in events)
    assert {"AST-DC-01", "AST-LNX-01", "AST-FW-01"} <= {e["host_id"] for e in events}
    assert events[0]["event_id"] == "evt-000001"


def test_bad_line_goes_to_dead_letter(tmp_path):
    (tmp_path / "linux_auth.txt").write_text("garbage line\n", encoding="utf-8")
    events, dead = normalize_dir(tmp_path)
    assert events == [] and dead[0]["reason"] == "not understood by parser"


def test_ssh_publickey_and_arpwatch():
    k = parsers.parse_linux_auth("Dec 20 09:00:01 app-srv01 sshd[1]: Accepted publickey for admin from 10.10.0.30 port 5 ssh2")
    a = parsers.parse_linux_auth("Dec 20 09:30:00 app-srv01 arpwatch: changed ethernet address 10.10.0.1 de:ad:be:ef:00:66 (00:0c:29:aa:bb:01) eth0")
    assert k["event_type"] == "ssh_success" and k["user"] == "admin"
    assert a["event_type"] == "arp_change" and a["dst_ip"] == "10.10.0.1" and a["mitre_hint"] == "T1557.002"


def test_fortigate_dns_qname_goes_to_domain():
    line = 'date=2026-12-20 time=09:30:30 devname="fgt01" type="utm" subtype="dns" srcip=10.10.0.31 dstport=53 qname="abc.t.exfil-lab.test" action="pass"'
    e = parsers.parse_fortigate(line)
    assert e["event_type"] == "dns_query" and e["domain"] == "abc.t.exfil-lab.test"
