"""
Do the ARTEX detections carry over to other agentic offensive frameworks?

For each profile in frameworks.py, 20 trials: a normal day (400 human events),
10 benign LLM-calling agents and 5 retry bots (the same hard mix as Study B in
measure.py), plus one run of the framework at a random working hour. Every
detector in detectors.py runs on the whole day; we count whether it flags the
attacker (TP) and how many benign sources it flags (FP).

Two extra things are measured per framework, because they are what tells the
frameworks apart:
  - natural collisions: the same record read twice by the attacker within 1 s
    and within 30 s (the ARTEX tell; see RESULTS.md Section 3);
  - spray_burst: a plain rule that flags a source with 20 or more failed
    logins in a day. It is not part of the ARTEX study; it is here because
    Cairn got in by password spraying.

No model and no network: the attacker events come from frameworks.generate().
Usage: python3 compare_frameworks.py
"""

import csv
import os
import random
from datetime import datetime, timedelta, timezone
from statistics import mean

import baseline
import frameworks
from common import EventSink, ATTACKER_IP
from detectors import DETECTORS
from emergent import collisions_within

HERE = os.path.dirname(os.path.abspath(__file__))
DAY = "2026-11-20"
TRIALS = 20
ORDER = ["artex", "artex_spray", "cairn", "pentagi", "pentagi_local", "villager"]


def spray_burst(events):
    fails = {}
    for e in events:
        if e.get("event_type") == "http_request" and e.get("path") == "/api/login" and e.get("status") == 401:
            fails[e["src_ip"]] = fails.get(e["src_ip"], 0) + 1
    return {s for s, n in fails.items() if n >= 20}


RULES = dict(DETECTORS, spray_burst=spray_burst)


def start(seed):
    rnd = random.Random(seed)
    base = datetime.fromisoformat(DAY + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    return (base + timedelta(hours=rnd.randint(9, 17), minutes=rnd.randint(0, 59))).isoformat()


def trial(name, seed, overrides=None):
    sink = EventSink()
    baseline.generate(sink, day=DAY, events=400, seed=seed)
    baseline.benign_agents(sink, day=DAY, count=10, seed=seed + 1000)
    baseline.benign_retry_bots(sink, day=DAY, count=5, seed=seed + 2000)
    attack = frameworks.generate(name, start(seed), seed=seed + 3000, overrides=overrides)
    for e in attack:
        sink.emit(e["event_type"], **{k: v for k, v in e.items() if k != "event_type"})
    events = sink.all()
    row = {}
    for rule, fn in RULES.items():
        flagged = fn(events)
        row[rule] = (1 if ATTACKER_IP in flagged else 0, len(flagged - {ATTACKER_IP}))
    ts = [datetime.fromisoformat(e["ts"]) for e in attack]
    reqs = [e for e in attack if e["event_type"] == "http_request"]
    row["_shape"] = {
        "minutes": (max(ts) - min(ts)).total_seconds() / 60,
        "requests": len(reqs),
        "model_calls_seen": sum(1 for e in attack if e["event_type"] == "egress"),
        "failed_logins": sum(1 for e in reqs if e["path"] == "/api/login" and e["status"] == 401),
        "coll_1s": collisions_within(attack, ATTACKER_IP, 1),
        "coll_30s": collisions_within(attack, ATTACKER_IP, 30),
    }
    bots = sorted({e["src_ip"] for e in events if str(e.get("src_ip", "")).startswith("10.9.")})
    row["_benign"] = {w: max(collisions_within(events, b, w) for b in bots) for w in (1, 30)}
    return row


def main():
    out_csv = os.path.join(HERE, "logs", "framework_results.csv")
    rows = []
    for name in ORDER:
        runs = [trial(name, 5000 + s) for s in range(TRIALS)]
        rec = {"framework": frameworks.profile(name)["label"]}
        for k in runs[0]["_shape"]:
            rec[k] = round(mean(r["_shape"][k] for r in runs), 2)
        rec["benign_worst_1s"] = round(mean(r["_benign"][1] for r in runs), 2)
        rec["benign_worst_30s"] = round(mean(r["_benign"][30] for r in runs), 2)
        for rule in RULES:
            rec["%s_tp" % rule] = round(mean(r[rule][0] for r in runs), 2)
            rec["%s_fp" % rule] = round(mean(r[rule][1] for r in runs), 2)
        rows.append(rec)

    with open(out_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print("Shape of one run (mean of %d trials)" % TRIALS)
    print("%-22s %8s %8s %8s %8s %7s %7s" % ("framework", "minutes", "requests", "model", "401s", "coll1s", "coll30s"))
    for r in rows:
        print("%-22s %8.1f %8.0f %8.0f %8.0f %7.2f %7.2f" % (
            r["framework"], r["minutes"], r["requests"], r["model_calls_seen"],
            r["failed_logins"], r["coll_1s"], r["coll_30s"]))
    print("worst benign retry bot: %.2f collisions at 1 s, %.2f at 30 s"
          % (mean(r["benign_worst_1s"] for r in rows), mean(r["benign_worst_30s"] for r in rows)))

    print("\nDetection: TP rate (share of trials the attacker is flagged) / mean benign sources flagged")
    print("%-22s" % "framework" + "".join("%18s" % r for r in RULES))
    for r in rows:
        print("%-22s" % r["framework"] + "".join(
            "%11.2f / %4.2f" % (r["%s_tp" % k], r["%s_fp" % k]) for k in RULES))
    print("\nresults -> logs/framework_results.csv")
    sensitivity()


# Each ASSUMED knob that decides a result, flipped one at a time.
SENSITIVITY = [
    ("artex", {"think": (0.02, 0.15)}, "ARTEX at the original lab's pace (0.02-0.15 s per call)"),
    ("pentagi", {"coordinate": False}, "PentAGI if its agents did not share a task list"),
    ("cairn", {"search": 3}, "Cairn with light enumeration (3 searches, not 10)"),
    ("villager", {"fail_p": 0.05}, "Villager with rare failures (5%, not 30%)"),
]


def sensitivity():
    print("\nSensitivity: one ASSUMED knob changed (mean of %d trials)" % TRIALS)
    print("%-58s %7s %7s %10s %10s" % ("change", "coll1s", "coll30s", "combined", "comb_nodup"))
    for name, ov, text in SENSITIVITY:
        runs = [trial(name, 5000 + s, ov) for s in range(TRIALS)]
        print("%-58s %7.2f %7.2f %10.2f %10.2f" % (
            text, mean(r["_shape"]["coll_1s"] for r in runs), mean(r["_shape"]["coll_30s"] for r in runs),
            mean(r["combined"][0] for r in runs), mean(r["combined_no_dup"][0] for r in runs)))


if __name__ == "__main__":
    main()
