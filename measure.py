"""
The measurement (research rung): now with robustness tests.

Two studies:
  A. NOISE SWEEP  : as benign LLM-calling agents grow, which detector holds?
  B. ROBUSTNESS   : does the winner survive (i) an EVASIVE attacker that
                     dedupes its sub-agents, and (ii) benign RETRY/pagination
                     bots that re-read the same record within seconds?

No model needed: this is about log separability, not the attacker's brain
(the model-driven path is validated separately in run_scenario).
"""

import csv
import os
import random
import threading
from datetime import datetime, timedelta, timezone

import baseline
from common import EventSink, ATTACKER_IP
from attacker import MockDriver, Attacker
from detectors import DETECTORS
from portal import make_server
from run_scenario import compress_timeline

HERE = os.path.dirname(os.path.abspath(__file__))
DAY = "2026-11-20"
TRIALS = 20
BENIGN_CONDS = [0, 2, 5, 10, 20]
HUMAN_EVENTS = 400


def gen_attack(collide):
    """Live attack over loopback; collide=False = evasive (no repeat reads)."""
    sink = EventSink()
    srv = make_server(sink)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        Attacker(sink, driver=MockDriver()).run(collide=collide)
    finally:
        srv.shutdown()
    return sink.all()


def _burst_start(seed):
    rnd = random.Random(seed)
    base = datetime.fromisoformat(DAY + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    return (base + timedelta(hours=rnd.randint(9, 17),
                             minutes=rnd.randint(0, 59))).isoformat()


def _emit(sink, events):
    for e in events:
        fields = {k: v for k, v in e.items() if k != "event_type"}
        sink.emit(e["event_type"], **fields)


def one_trial(attack_raw, n_benign, n_retry, seed):
    sink = EventSink()
    baseline.generate(sink, day=DAY, events=HUMAN_EVENTS, seed=seed)
    baseline.benign_agents(sink, day=DAY, count=n_benign, seed=seed + 1000)
    baseline.benign_retry_bots(sink, day=DAY, count=n_retry, seed=seed + 2000)
    _emit(sink, compress_timeline(attack_raw, _burst_start(seed)))
    events = sink.all()
    out = {}
    for name, det in DETECTORS.items():
        flagged = det(events)
        out[name] = (1 if ATTACKER_IP in flagged else 0,
                     len(flagged - {ATTACKER_IP}))
    return out


def _run(attack_raw, n_benign, n_retry):
    agg = {name: [0, 0] for name in DETECTORS}
    for s in range(TRIALS):
        row = one_trial(attack_raw, n_benign, n_retry, 1000 + s)
        for name, (tp, fp) in row.items():
            agg[name][0] += tp
            agg[name][1] += fp
    return {n: (v[0] / TRIALS, v[1] / TRIALS) for n, v in agg.items()}


def study_noise(attack_collide, writer):
    print("\n=== STUDY A: noise sweep (benign LLM agents), colliding attacker ===")
    print("%-16s | benign | TP rate | mean FP" % "detector")
    print("-" * 52)
    for name in DETECTORS:
        for n in BENIGN_CONDS:
            tpr, fpm = _run(attack_collide, n, 0)[name]
            writer.writerow(["noise", name, n, 0, "collide", "%.2f" % tpr, "%.2f" % fpm])
            print("%-16s | %6d | %6.2f  | %6.2f" % (name, n, tpr, fpm))
        print("-" * 52)


def study_robustness(attack_collide, attack_evasive, writer):
    print("\n=== STUDY B: robustness (benign fixed=10) ===")
    print("%-16s | attacker | retry bots | TP rate | mean FP" % "detector")
    print("-" * 64)
    cases = [("collide", attack_collide, 0), ("collide", attack_collide, 5),
             ("evasive", attack_evasive, 0), ("evasive", attack_evasive, 5)]
    for name in ("combined", "combined_no_dup", "naive_egress"):
        for label, atk, retry in cases:
            tpr, fpm = _run(atk, 10, retry)[name]
            writer.writerow(["robust", name, 10, retry, label, "%.2f" % tpr, "%.2f" % fpm])
            print("%-16s | %-8s | %10d | %6.2f  | %6.2f"
                  % (name, label, retry, tpr, fpm))
        print("-" * 64)


def main():
    attack_collide = gen_attack(True)
    attack_evasive = gen_attack(False)
    out = os.path.join(HERE, "logs", "study_results.csv")
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["study", "detector", "benign", "retry_bots",
                    "attacker", "tp_rate", "mean_false_pos"])
        study_noise(attack_collide, w)
        study_robustness(attack_collide, attack_evasive, w)
    print("\n%d trials/condition. results -> logs/study_results.csv" % TRIALS)


if __name__ == "__main__":
    main()
