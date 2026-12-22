"""Step 2.5 - behaviour features for the ML models (SRS M06-02).

One row of numbers per event, describing what the same source did in the last 60 seconds.
Deliberately NOT used: IP addresses, user names, host names, exercise_run_id (DEP-02) - a model
that memorises "10.10.0.66 is bad" would be useless against a new attacker.
"""
import math
from collections import Counter, deque
from datetime import datetime

from pipeline.labels import strip_for_ml

WINDOW_S = 60

FEATURES = [
    "events_60s",            # how busy this source is
    "failed_logons_60s",     # login burst (spraying / brute force)
    "distinct_users_60s",    # one source trying many accounts
    "dns_queries_60s",       # tunnelling sends many queries
    "dns_entropy",           # random-looking names (tunnelling)
    "dns_label_len",         # very long first label (tunnelling)
    "same_zone_dns_60s",     # many queries to one parent domain
    "rc4_tickets_60s",       # Kerberoasting
    "distinct_services_60s", # many service tickets at once
    "distinct_hosts_60s",    # lateral movement
    "is_failed_logon",
    "is_privilege_event",    # sudo / cron change
    "is_network_change",     # ARP change / firewall deny
]

# Plain words for the explanations.
DESCRIPTIONS = {
    "events_60s": "events from this source in 60 s",
    "failed_logons_60s": "failed logons from this source in 60 s",
    "distinct_users_60s": "different accounts tried in 60 s",
    "dns_queries_60s": "DNS queries from this source in 60 s",
    "dns_entropy": "randomness (entropy) of the DNS name",
    "dns_label_len": "length of the first DNS label",
    "same_zone_dns_60s": "queries to the same parent domain in 60 s",
    "rc4_tickets_60s": "RC4 Kerberos tickets in 60 s",
    "distinct_services_60s": "different service accounts requested in 60 s",
    "distinct_hosts_60s": "different hosts touched in 60 s",
    "is_failed_logon": "this event is a failed logon",
    "is_privilege_event": "this event changes privileges (sudo/cron)",
    "is_network_change": "this event is an ARP change or firewall deny",
}

_FAILED = ("logon_failed", "ssh_failed")


def entropy(text):
    """Shannon entropy in bits per character: 'mail' is low, 'x9q2kf7...' is high."""
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def _service(raw):
    start = raw.find('"ServiceName": "')
    return raw[start + 16:raw.find('"', start + 16)] if start >= 0 else None


def build_features(events):
    """Return one list of len(FEATURES) numbers per event (same order as events)."""
    history = {}  # source -> events of the last WINDOW_S seconds
    matrix = []
    for ev in events:
        clean = strip_for_ml(ev)  # DEP-02: no exercise tag can reach the features
        now = datetime.strptime(clean["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ")
        source = clean.get("src_ip") or clean["host_id"]
        domain = clean.get("domain") or ""
        label, _, zone = domain.partition(".")
        kind = clean["event_type"]
        rc4 = kind == "kerberos_tgs" and clean.get("mitre_hint") == "T1558.003"
        item = (now, kind, clean.get("user"), clean["host_id"], zone, rc4,
                _service(ev["raw_log"]) if kind == "kerberos_tgs" else None)

        window = history.setdefault(source, deque())
        window.append(item)
        while (now - window[0][0]).total_seconds() > WINDOW_S:
            window.popleft()

        failed = [w for w in window if w[1] in _FAILED]
        dns = [w for w in window if w[1] == "dns_query"]
        matrix.append([
            len(window),
            len(failed),
            len({w[2] for w in failed if w[2]}),
            len(dns),
            round(entropy(label), 3),
            len(label),
            sum(1 for w in dns if zone and w[4] == zone),
            sum(1 for w in window if w[5]),
            len({w[6] for w in window if w[6]}),
            len({w[3] for w in window}),
            int(kind in _FAILED),
            int(kind in ("sudo", "cron_change")),
            int(kind in ("arp_change", "fw_deny")),
        ])
    return matrix
