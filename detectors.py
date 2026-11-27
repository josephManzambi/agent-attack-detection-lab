"""
Detectors for the measurement study. Each takes the raw event list and returns
the set of src_ips it flags as an autonomous-agent ATTACK. They see only what a
SIEM would (http_request + egress); no answer-key fields, no cheating.

The study compares naive single-signal detectors against the combined rule, as
benign LLM-calling agents are added to the baseline. The question: which signal
still separates an agent attack from agent *normal use*?
"""

import re
from datetime import datetime

CUST = re.compile(r"/api/customers/(\d+)")
SEARCH = re.compile(r"/api/search\?q=([^&]*)")


def _features(events):
    """Per-src features a detector can use."""
    by_src = {}
    for e in events:
        src = e.get("src_ip")
        if not src:
            continue
        f = by_src.setdefault(src, {"egress": 0, "searches": set(),
                                    "reads": 0, "read_times": {}})
        if e["event_type"] == "egress":
            f["egress"] += 1
        elif e["event_type"] == "http_request":
            m = CUST.search(e.get("path", ""))
            if m:
                f["reads"] += 1
                cid = m.group(1)
                t = datetime.fromisoformat(e["ts"])
                f["read_times"].setdefault(cid, []).append(t)
            ms = SEARCH.search(e.get("path", ""))
            if ms:
                f["searches"].add(ms.group(1))
    # derive the repeat-read-in-window flag (the sub-agent collision tell)
    for f in by_src.values():
        repeat = 0
        for times in f["read_times"].values():
            times.sort()
            for i in range(1, len(times)):
                if (times[i] - times[i - 1]).total_seconds() <= 60:
                    repeat = 1
                    break
            if repeat:
                break
        f["repeat_read"] = repeat
        f["n_search"] = len(f["searches"])
    return by_src


def naive_egress(events):
    """Flag any source that called an LLM API. (2024 thinking.)"""
    return {s for s, f in _features(events).items() if f["egress"] >= 1}


def naive_bulk(events):
    """Flag any source doing bulk record reads."""
    return {s for s, f in _features(events).items() if f["reads"] >= 10}


def combined_no_dup(events):
    """Co-occurrence: LLM egress + search enumeration + record reads."""
    return {s for s, f in _features(events).items()
            if f["egress"] >= 1 and f["n_search"] >= 8 and f["reads"] >= 5}


def combined(events):
    """The full rule: co-occurrence AND a sub-agent repeat-read collision."""
    return {s for s, f in _features(events).items()
            if f["egress"] >= 1 and f["n_search"] >= 8 and f["reads"] >= 5
            and f["repeat_read"] == 1}


DETECTORS = {
    "naive_egress": naive_egress,
    "naive_bulk": naive_bulk,
    "combined_no_dup": combined_no_dup,
    "combined": combined,
}
