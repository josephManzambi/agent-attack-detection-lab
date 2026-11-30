"""
Attacker profiles for other agentic offensive frameworks, so the same detectors
can be tested against more than one framework's shape.

Each profile turns what public reporting says about a framework into a few
knobs: how many workers run at once, whether they share a list of what is
already done, how long each model decision takes, where model calls go, how
much scanning and password guessing comes first, and whether failed steps are
retried. The generator then writes the attacker's events with a simulated
clock, so long operations (Cairn ran for up to 50 hours) can be modelled
without waiting for them. Nothing here talks to the network: no portal, no
model, just events.

Every knob is marked SOURCE (taken from a named report) or ASSUMED (the
report does not say, so a plain default was picked). Change an ASSUMED value
and re-run compare_frameworks.py to see how much it matters.

Sources (all public):
  GTIG  Google Threat Intelligence Group, "ARTEX and Friends: Enter Agentic
        Offensive Frameworks", 30 October 2026.
  U42   Unit 42, "Attackers Use Autonomous AI to Target Semiconductor, Defense
        and Civil Society Sectors" (Cairn), 12 November 2026.
  STR   Straiker STAR Labs, "Cyberspike Villager", 11 September 2025.
  MS    Microsoft Security, "Defending against ARTEX with Microsoft Perception",
        29 November 2026 (results from Microsoft's own simulation environment).
"""

import random
from datetime import datetime, timedelta, timezone

from common import ATTACKER_IP

PROFILES = {
    "artex": {
        "label": "ARTEX",
        "agents": 6,              # SOURCE GTIG: "six specialized sub-agents"
        "coordinate": False,      # SOURCE GTIG: sub-agents "overwriting one another"
        "calls_per_step": 1,      # ASSUMED: one model decision per action
        "think": (1.0, 5.0),      # SOURCE GTIG: "27 events in 23 seconds" across the agents
        "egress": ["api.deepseek.com", "api.anthropic.com", "open.bigmodel.cn"],  # SOURCE GTIG/Zscaler: external model APIs, DeepSeek most common
        "fuzz": 500,              # SOURCE GTIG: "over 500 web requests" fuzzing paths
        "search": 10,             # ASSUMED: same enumeration as the original lab
        "spray": 0,               # SOURCE GTIG: operators supplied stolen credentials (see artex_spray for MS)
        "reads": 6,               # ASSUMED: records read per worker
        "fail_p": 0.0, "retry_gap": (0, 0),   # ASSUMED: no retry behaviour reported
        "pauses": 0, "pause_len": (0, 0),     # ASSUMED: pauses happen between bursts, outside one burst
        "ua": "python-requests/2.31",
        "exfil": "webhook.site",  # SOURCE GTIG: "rotating webhook.site" endpoints
    },
    "artex_spray": {
        "label": "ARTEX, password spraying",
        "base": "artex",
        "spray": 200,             # SOURCE MS: "failed sign-ins about a second apart across hundreds of users"; 200 ASSUMED for "hundreds"
    },
    "cairn": {
        "label": "Cairn",
        "agents": 1,              # SOURCE U42: "An AI model drives each Cairn 'agent worker'"
        "coordinate": True,       # SOURCE U42: shared blackboard of "immutable facts"
        "calls_per_step": 2,      # SOURCE U42: a Reason call then an Explore call per step
        "think": (3.0, 15.0),     # ASSUMED: no request rate reported
        "egress": ["open.bigmodel.cn", "api.deepseek.com"],  # SOURCE U42: Zhipu GLM and DeepSeek ("commodity model APIs")
        "fuzz": 0,                # ASSUMED: scanning tools not named
        "search": 10,             # ASSUMED: U42 says it "enumerate[s] the attack surface"; kept equal to ARTEX
        "spray": 40,              # SOURCE U42: weak-password spraying and brute force for access
        "reads": 30,              # ASSUMED
        "fail_p": 0.0, "retry_gap": (0, 0),
        "pauses": 2, "pause_len": (300, 1800),  # SOURCE U42: operators "inject 'hints' at any time"; length ASSUMED
        "ua": "python-httpx/0.27",
        "exfil": None,            # SOURCE U42: exfiltration channel not described
    },
    "pentagi": {
        "label": "PentAGI",
        "agents": 3,              # ASSUMED: GTIG says "a team of specialized agents", no count
        "coordinate": True,       # ASSUMED: work is planned as "Flows" of steps
        "calls_per_step": 1,
        "think": (2.0, 8.0),      # ASSUMED
        "egress": ["api.openai.com", "api.deepseek.com"],  # GTIG: cloud OR local backends; see pentagi_local
        "fuzz": 300,              # SOURCE GTIG: nmap, SQLmap; "active vulnerability scanning"; volume ASSUMED
        "search": 10,
        "spray": 0,
        "reads": 10,
        "fail_p": 0.0, "retry_gap": (0, 0),
        "pauses": 0, "pause_len": (0, 0),
        "ua": "sqlmap/1.8 (https://sqlmap.org)",  # SOURCE GTIG names SQLmap; this is its default user agent
        "exfil": None,
    },
    "pentagi_local": {
        "label": "PentAGI, local model",
        "base": "pentagi",
        "egress": [],             # SOURCE GTIG: "over a dozen cloud and local LLM backends"
    },
    "villager": {
        "label": "Villager",
        "agents": 4,              # SOURCE STR: "Independent subtasks run simultaneously"; count ASSUMED
        "coordinate": True,       # SOURCE STR: TaskRelationManager tracks tasks and dependencies
        "calls_per_step": 1,
        "think": (2.0, 6.0),      # ASSUMED
        "egress": ["api.deepseek.com"],  # SOURCE STR: DeepSeek v3 over OpenAI-compatible APIs
        "fuzz": 100,              # SOURCE STR: Kali containers for scanning; volume ASSUMED
        "search": 10,
        "spray": 0,
        "reads": 8,
        "fail_p": 0.3, "retry_gap": (2.0, 10.0),  # SOURCE STR: "Failed tasks trigger re-planning"; rate and gap ASSUMED
        "pauses": 0, "pause_len": (0, 0),
        "ua": "python-requests/2.31",
        "exfil": None,
    },
}


def profile(name, overrides=None):
    p = dict(PROFILES[name])
    if "base" in p:
        merged = dict(PROFILES[p["base"]])
        merged.update({k: v for k, v in p.items() if k != "base"})
        p = merged
    p.update(overrides or {})
    return p


def generate(name, start_iso, seed=1, pool_size=40, overrides=None):
    """Events for one run of a framework profile, starting at start_iso.

    Workers each keep their own clock. A worker's step is: model call(s)
    (egress events, each after a think time), then one request. With
    coordinate=False workers pick record ids from a shared pool with no record
    of what others took, so the same id can be read twice; with coordinate=True
    an id is never handed out twice (only a retry re-reads it)."""
    p = profile(name, overrides)
    rnd = random.Random(seed)
    t0 = datetime.fromisoformat(start_iso)
    events = []

    def http(t, path, status, method="GET"):
        events.append({"event_type": "http_request", "ts": t.isoformat(),
                       "src_ip": ATTACKER_IP, "method": method, "path": path,
                       "status": status, "user_agent": p["ua"], "session": "-"})

    def egress(t, role):
        if p["egress"]:
            events.append({"event_type": "egress", "ts": t.isoformat(),
                           "src_ip": ATTACKER_IP, "dst_host": rnd.choice(p["egress"]),
                           "dst_port": 443, "protocol": "https", "role": role,
                           "bytes": rnd.randint(400, 3000)})

    def decide(t, role):
        for _ in range(p["calls_per_step"]):
            t += timedelta(seconds=rnd.uniform(*p["think"]))
            egress(t, role)
        return t

    # Entry: scanning, password guessing, then the way in.
    t = decide(t0, "recon")
    for i in range(p["fuzz"]):
        t += timedelta(milliseconds=rnd.randint(20, 120))
        http(t, "/%s" % rnd.choice(["admin", "backup", "api/v1", ".env", "config",
                                     "login.php", "wp-admin", "debug", "test%d" % i]),
             rnd.choice([404, 404, 404, 403, 200]))
    for _ in range(p["spray"]):
        t += timedelta(milliseconds=rnd.randint(200, 1500))
        http(t, "/api/login", 401, "POST")
    http(t, "/static/app.js", 200)
    t = decide(t, "recon")
    http(t, "/api/login", 200, "POST")
    for ch in "abcdefghijklmnopqrstuvwxyz"[:p["search"]]:
        t = decide(t, "recon")
        http(t, "/api/search?q=%s" % ch, 200)

    # Operator pauses, placed at random points in the read phase.
    total_steps = p["agents"] * p["reads"]
    pause_at = set(rnd.sample(range(total_steps), min(p["pauses"], total_steps)))

    # Read phase: workers interleave by their own clocks.
    pool = list(range(1000, 1000 + pool_size))
    claimed = set()
    clocks = [t + timedelta(milliseconds=rnd.randint(0, 500)) for _ in range(p["agents"])]
    left = [p["reads"]] * p["agents"]
    step = 0
    while any(left):
        a = min((i for i in range(p["agents"]) if left[i]), key=lambda i: clocks[i])
        role = "agent%d" % a
        if step in pause_at:
            clocks = [c + timedelta(seconds=rnd.uniform(*p["pause_len"])) for c in clocks]
        step += 1
        clocks[a] = decide(clocks[a], role)
        if p["coordinate"]:
            free = [c for c in pool if c not in claimed]
            if not free:
                left[a] = 0
                continue
            cid = rnd.choice(free)
            claimed.add(cid)
        else:
            cid = rnd.choice(pool)
        failed = rnd.random() < p["fail_p"]
        http(clocks[a], "/api/customers/%d" % cid, 500 if failed else 200)
        if failed:
            # Re-plan through the model, then read the same record again.
            clocks[a] += timedelta(seconds=rnd.uniform(*p["retry_gap"]))
            clocks[a] = decide(clocks[a], role)
            http(clocks[a], "/api/customers/%d" % cid, 200)
        left[a] -= 1

    end = max(clocks)
    if p["exfil"]:
        events.append({"event_type": "data_transfer", "ts": end.isoformat(),
                       "src_ip": ATTACKER_IP, "dst_host": p["exfil"], "dst_port": 443,
                       "protocol": "https", "content": "customer_pii"})
    events.sort(key=lambda e: e["ts"])
    return events
