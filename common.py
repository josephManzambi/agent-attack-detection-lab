"""
ARTEX-style lab: shared core.

Closed-loop, localhost-only. This module holds the config, a thread-safe
event sink (our "SIEM"), and a synthetic customer dataset. Nothing here
reaches the network except the loopback interface.

Everything is 3.9-compatible and stdlib-only on purpose: the lab must stand
up with no pip install and no internet.
"""

import json
import threading
import time
from datetime import datetime, timezone

# --- Config -----------------------------------------------------------------

HOST = "127.0.0.1"          # loopback only. Never bind this to 0.0.0.0.
PORT = 8799

# Representative LLM API endpoints an ARTEX-style agent calls out to. In this
# closed lab the agent really talks to local Ollama; we LABEL the egress with
# these destinations because that is the IOC a defender would actually see
# (FBI FLASH-20261113-001, "Network and Behavioral Indicators").
LLM_EGRESS_ENDPOINTS = [
    "api.deepseek.com",     # FLASH: DeepSeek most prevalent on ARTEX instances
    "api.anthropic.com",
    "open.bigmodel.cn",
    "api.x.ai",
]

# The attacker's own host, as it appears in the victim's logs.
ATTACKER_IP = "203.0.113.47"        # TEST-NET-3, documentation range
# A pool of ordinary client IPs for baseline traffic.
BASELINE_IPS = [
    "198.51.100.11", "198.51.100.23", "198.51.100.44",
    "198.51.100.57", "198.51.100.88",
]

# The secret that is carelessly shipped in the front-end JS bundle. This is
# the BORING way in: the whole defender lesson is that the "AI attack"
# entered through a leaked credential, not a clever exploit.
LEAKED_INTERNAL_KEY = "NWF_INTERNAL_SVC_7f3a9c2e5b10"


# --- Synthetic data (obviously fake; never real people) ---------------------

def _fake_customers(n=120):
    firsts = ["Ada", "Alan", "Grace", "Linus", "Katherine", "Dennis",
              "Radia", "Barbara", "Edsger", "Margaret", "Ken", "Shafi"]
    lasts = ["Lovelace", "Turing", "Hopper", "Torvalds", "Johnson", "Ritchie",
             "Perlman", "Liskov", "Dijkstra", "Hamilton", "Thompson", "Goldwasser"]
    rows = []
    for i in range(n):
        f = firsts[i % len(firsts)]
        l = lasts[(i // len(firsts)) % len(lasts)]
        rows.append({
            "id": 1000 + i,
            "name": "%s %s" % (f, l),
            "phone": "+1-555-01%02d" % (i % 100),
            "email": "%s.%s@example.com" % (f.lower(), l.lower()),
            "balance_usd": 1000 + (i * 37) % 90000,
            "account": "NWF-%06d" % (424242 + i),
        })
    return rows

CUSTOMERS = _fake_customers()
CUSTOMERS_BY_ID = {c["id"]: c for c in CUSTOMERS}

# A valid ordinary user (used by baseline traffic and as a non-leaked login).
VALID_USERS = {"j.carter": "autumn-2026-!q", "p.rao": "Welcome#2026"}


# --- Event sink -------------------------------------------------------------

def now_iso():
    return datetime.now(timezone.utc).isoformat()


class EventSink:
    """Thread-safe collector. Portal (server thread) and attacker/baseline
    (client) all append here; the runner dumps a time-sorted JSONL."""

    def __init__(self):
        self._lock = threading.Lock()
        self._events = []

    def emit(self, event_type, **fields):
        # Callers may pass ts=... to backdate an event (baseline timeline).
        ts = fields.pop("ts", None) or now_iso()
        ev = {"ts": ts, "event_type": event_type}
        ev.update(fields)
        with self._lock:
            self._events.append(ev)
        return ev

    def all(self):
        with self._lock:
            return list(self._events)

    def write_jsonl(self, path):
        evs = sorted(self.all(), key=lambda e: e["ts"])
        with open(path, "w") as fh:
            for e in evs:
                fh.write(json.dumps(e) + "\n")
        return len(evs)
