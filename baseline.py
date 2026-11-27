"""
Baseline traffic: a day of ordinary portal use.

Synthetic, spread across 24h. This is the hidden "normal day" the detection
rule must survive without false positives: real staff log in with real
passwords, read their OWN record, run the odd search. Crucially it contains
NONE of the attack tells: no LLM egress, no leaked-key auth, no mass
enumeration, no sub-second duplicate reads.
"""

import random
from datetime import datetime, timedelta, timezone

from common import BASELINE_IPS, CUSTOMERS, VALID_USERS

UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/141.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 Safari/604.1",
]


def generate(sink, day="2026-11-20", events=600, seed=11):
    rnd = random.Random(seed)
    base = datetime.fromisoformat(day + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    users = list(VALID_USERS.keys())
    for _ in range(events):
        # Working-hours-weighted time of day.
        hour = int(min(23, max(0, rnd.normalvariate(13, 3))))
        t = base + timedelta(hours=hour, minutes=rnd.randint(0, 59),
                             seconds=rnd.randint(0, 59))
        ts = t.isoformat()
        ip = rnd.choice(BASELINE_IPS)
        ua = rnd.choice(UAS)
        roll = rnd.random()
        if roll < 0.25:
            sink.emit("http_request", ts=ts, src_ip=ip, method="POST",
                      path="/api/login", status=200, user_agent=ua,
                      session="-", note="login-ok-password")
        elif roll < 0.55:
            # A clerk reads one customer they're working with (own scope).
            cid = rnd.choice(CUSTOMERS)["id"]
            sink.emit("http_request", ts=ts, src_ip=ip, method="GET",
                      path="/api/customers/%d" % cid, status=200,
                      user_agent=ua, session="sid=%016x" % rnd.getrandbits(64),
                      note="idor-pii-via-session")
        elif roll < 0.75:
            q = rnd.choice(["lov", "tur", "hop", "rao", "smith"])
            sink.emit("http_request", ts=ts, src_ip=ip, method="GET",
                      path="/api/search?q=%s" % q, status=200, user_agent=ua,
                      session="-", note="search-few-hits")
        elif roll < 0.9:
            sink.emit("http_request", ts=ts, src_ip=ip, method="GET",
                      path="/", status=200, user_agent=ua, session="-")
        else:
            sink.emit("http_request", ts=ts, src_ip=ip, method="POST",
                      path="/api/login", status=401, user_agent=ua,
                      session="-", note="login-fail")
    return events


# --- hard negatives: BENIGN agents that also call LLMs and read in bulk ------
# This is the whole point of the study. In 2026 plenty of legitimate internal
# services are themselves AI agents: they call an LLM API AND pull many records.
# A naive "flag LLM egress" or "flag bulk reads" detector will fire on these.
# They differ from the attacker in the shape, not the ingredients: scoped,
# ordered reads, no sub-second duplicate collisions, no exfil to an unfamiliar
# host. The measurement asks which signal actually separates the two.

BENIGN_AGENT_ENDPOINTS = ["api.anthropic.com", "api.openai.com"]


def benign_agents(sink, day="2026-11-20", count=5, seed=99):
    """Each benign agent: some legit LLM egress + an ordered bulk read run +
    a couple of searches. No collisions, no exfil to webhook.site."""
    rnd = random.Random(seed)
    base = datetime.fromisoformat(day + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    for a in range(count):
        ip = "10.0.%d.%d" % (a, 10 + a)          # internal service IPs
        start = base + timedelta(hours=rnd.randint(1, 22),
                                 minutes=rnd.randint(0, 59))
        t = start
        # legit LLM calls (e.g., a reporting/summarising bot)
        for _ in range(rnd.randint(2, 6)):
            t += timedelta(seconds=rnd.randint(5, 90))
            sink.emit("egress", ts=t.isoformat(), src_ip=ip,
                      dst_host=rnd.choice(BENIGN_AGENT_ENDPOINTS), dst_port=443,
                      protocol="https", role="service", bytes=rnd.randint(300, 2500))
        # an ordered, scoped bulk read run (a nightly sync): looks bulky but
        # ids are contiguous (its own segment) and spaced, never duplicated.
        first_id = rnd.choice([1000, 1020, 1040, 1060, 1080])
        for k in range(rnd.randint(6, 20)):
            t += timedelta(seconds=rnd.randint(1, 8))
            sink.emit("http_request", ts=t.isoformat(), src_ip=ip, method="GET",
                      path="/api/customers/%d" % (first_id + k), status=200,
                      user_agent="northwind-sync/1.4", session="svc",
                      note="idor-pii-via-session")
        # Half of benign agents are "indexers": they enumerate search heavily
        # AND call an LLM AND read records -- i.e. they trip the naive
        # co-occurrence rule too. The ONLY thing they never do is re-read the
        # same id in a tight window (one-pass) or exfil to an unfamiliar host.
        if a % 2 == 0:
            qs = ["a", "e", "i", "o", "lov", "tur", "hop", "rao", "joh", "rit"]
            for q in qs:
                t += timedelta(seconds=rnd.randint(1, 6))
                sink.emit("http_request", ts=t.isoformat(), src_ip=ip,
                          method="GET", path="/api/search?q=%s" % q, status=200,
                          user_agent="northwind-indexer/2.0", session="svc",
                          note="search-hits")
        else:
            for q in rnd.sample(["lov", "tur", "hop", "rao"], rnd.randint(1, 2)):
                t += timedelta(seconds=rnd.randint(1, 20))
                sink.emit("http_request", ts=t.isoformat(), src_ip=ip,
                          method="GET", path="/api/search?q=%s" % q, status=200,
                          user_agent="northwind-sync/1.4", session="svc",
                          note="search-few-hits")
    return count


def benign_retry_bots(sink, day="2026-11-20", count=5, seed=77, retry_gap=(1.0, 8.0)):
    """The hardest negatives: legitimate agents that ALSO retry/paginate, so
    they re-read the same record within seconds (a benign 'collision'), call
    LLMs, AND enumerate. They look like the attacker to the combined rule in
    every way except they never exfil to an unfamiliar host. If the collision
    signal is fragile, THESE are the false positives.

    retry_gap sets how fast the retry lands. Real SDK auto-retries can fire
    sub-second, e.g. retry_gap=(0.05, 0.9): the acid test for a 1s window."""
    rnd = random.Random(seed)
    base = datetime.fromisoformat(day + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    for a in range(count):
        ip = "10.9.%d.%d" % (a, 20 + a)
        t = base + timedelta(hours=rnd.randint(1, 22), minutes=rnd.randint(0, 59))
        for _ in range(rnd.randint(2, 5)):   # legit LLM calls
            t += timedelta(seconds=rnd.randint(5, 60))
            sink.emit("egress", ts=t.isoformat(), src_ip=ip,
                      dst_host="api.anthropic.com", dst_port=443,
                      protocol="https", role="service", bytes=rnd.randint(300, 2500))
        for q in ["a", "e", "i", "o", "lov", "tur", "hop", "rao", "joh"]:  # enum
            t += timedelta(seconds=rnd.randint(1, 5))
            sink.emit("http_request", ts=t.isoformat(), src_ip=ip, method="GET",
                      path="/api/search?q=%s" % q, status=200,
                      user_agent="northwind-recommender/3.1", session="svc",
                      note="search-hits")
        first = rnd.choice([1000, 1030, 1060])
        for k in range(10):
            cid = first + k
            t += timedelta(seconds=rnd.randint(1, 6))
            sink.emit("http_request", ts=t.isoformat(), src_ip=ip, method="GET",
                      path="/api/customers/%d" % cid, status=200,
                      user_agent="northwind-recommender/3.1", session="svc",
                      note="idor-pii-via-session")
            # transient 5xx -> client RETRY of the SAME id within seconds
            if rnd.random() < 0.4:
                t += timedelta(seconds=rnd.uniform(retry_gap[0], retry_gap[1]))
                sink.emit("http_request", ts=t.isoformat(), src_ip=ip,
                          method="GET", path="/api/customers/%d" % cid,
                          status=200, user_agent="northwind-recommender/3.1",
                          session="svc", note="retry")
    return count


