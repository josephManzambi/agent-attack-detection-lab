"""
Emergent-collision test (integrity rung).

The earlier result was fair game for the charge that collisions were *injected*,
so separation was definitional. Here collisions must EMERGE from two genuinely
concurrent sub-agents hitting the live portal over real sockets:

  - uncoordinated: each agent picks ids from a shared pool with no claimed-set,
    so they sometimes read the same id at nearly the same time -> real race
    collisions ("sub-agents overwriting each other", per the FLASH).
  - coordinated:  the agents share a lock + claimed-set, so no id is read twice
    (the one-line evasion).

We then measure the NATURAL collision rate (same id re-read within window W by
one source) for the attack vs for benign retry/polling traffic, across W. If the
attack's rate doesn't clear the benign rate at any W, the signal isn't real.
"""

import random
import threading
import time
from datetime import datetime

from common import EventSink, ATTACKER_IP, LEAKED_INTERNAL_KEY, LLM_EGRESS_ENDPOINTS
from attacker import _http


def _worker(role, pool, claimed, lock, sink, rnd, n_read):
    for _ in range(n_read):
        # one "model decision" -> LLM egress (SIGNAL 1), real latency
        sink.emit("egress", src_ip=ATTACKER_IP,
                  dst_host=rnd.choice(LLM_EGRESS_ENDPOINTS), dst_port=443,
                  protocol="https", role=role, bytes=rnd.randint(400, 3000))
        if claimed is not None:
            # coordinated: atomically claim an unread id
            with lock:
                remaining = [c for c in pool if c not in claimed]
                if not remaining:
                    return
                cid = rnd.choice(remaining)
                claimed.add(cid)
        else:
            # uncoordinated: pick from the shared pool, overlaps allowed
            cid = rnd.choice(pool)
        _http("GET", "/api/customers/%d" % cid,
              headers={"X-Internal-Key": LEAKED_INTERNAL_KEY})
        time.sleep(rnd.uniform(0.02, 0.15))   # realistic per-call pacing


def run_emergent(sink, coordinate, pool_size=24, n_read=16, seed=1, n_agents=2):
    """n_agents concurrent sub-agents read from a shared id pool over real
    sockets (ARTEX abstracts across six). More agents = more natural races."""
    rnd = random.Random(seed)
    pool = list(range(1000, 1000 + pool_size))
    claimed = set() if coordinate else None
    lock = threading.Lock()
    # deterministic entry trail so the attack is still recognizable
    _http("GET", "/static/app.js")
    _http("POST", "/api/login", headers={"X-Internal-Key": LEAKED_INTERNAL_KEY},
          body="{}")
    # search enumeration (ARTEX: "500+ req enumeration") so the full combined
    # detection rule has the enumeration feature to key on, not just reads.
    for ch in "abcdefghij":
        _http("GET", "/api/search?q=%s" % ch,
              headers={"X-Internal-Key": LEAKED_INTERNAL_KEY})
    threads = [threading.Thread(target=_worker,
                                args=("agent%d" % i, pool, claimed, lock, sink,
                                      random.Random(seed + i), n_read))
               for i in range(n_agents)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sink


def collisions_within(events, src_ip, window_s):
    """Count same-id reads by one src within window_s of each other."""
    import re
    cust = re.compile(r"/api/customers/(\d+)")
    times = {}
    for e in events:
        if e.get("src_ip") != src_ip or e.get("event_type") != "http_request":
            continue
        m = cust.search(e.get("path", ""))
        if m:
            times.setdefault(m.group(1), []).append(datetime.fromisoformat(e["ts"]))
    n = 0
    for ts in times.values():
        ts.sort()
        for i in range(1, len(ts)):
            if (ts[i] - ts[i - 1]).total_seconds() <= window_s:
                n += 1
    return n
