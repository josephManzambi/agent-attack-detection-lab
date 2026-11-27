"""
Measure NATURAL collision rates (emergent, not injected):
  - uncoordinated attacker (two racing sub-agents, overlaps allowed)
  - coordinated attacker (shared claimed-set, the one-line evasion)
  - benign retry/polling bots (legit same-id re-reads)
across collision windows W. If the uncoordinated attacker's rate doesn't clear
the benign rate at some W, the collision signal is not a real discriminator.
"""

import threading
from statistics import mean

import baseline
from common import EventSink, ATTACKER_IP
from portal import make_server
from emergent import run_emergent, collisions_within

WINDOWS = [1, 5, 30, 60]
TRIALS = 8


def _attack_trial(coordinate, seed):
    sink = EventSink()
    srv = make_server(sink)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        run_emergent(sink, coordinate=coordinate, seed=seed)
    finally:
        srv.shutdown()
    ev = sink.all()
    return {w: collisions_within(ev, ATTACKER_IP, w) for w in WINDOWS}


def _benign_trial(seed):
    sink = EventSink()
    baseline.benign_retry_bots(sink, count=5, seed=seed)
    ev = sink.all()
    srcs = sorted({e["src_ip"] for e in ev if str(e.get("src_ip", "")).startswith("10.9.")})
    # per-bot collision counts (worst single benign source is what pages a SOC)
    per = {w: [collisions_within(ev, s, w) for s in srcs] for w in WINDOWS}
    return {w: (mean(v) if v else 0, max(v) if v else 0) for w, v in per.items()}


def main():
    uncoord = [_attack_trial(False, 1000 + s) for s in range(TRIALS)]
    coord = [_attack_trial(True, 2000 + s) for s in range(TRIALS)]
    benign = [_benign_trial(3000 + s) for s in range(TRIALS)]

    print("\nNatural same-id re-read collisions (mean over %d trials)" % TRIALS)
    print("%-6s | attack uncoord | attack coord | benign retry (mean/worst)" % "window")
    print("-" * 70)
    for w in WINDOWS:
        a_un = mean(t[w] for t in uncoord)
        a_co = mean(t[w] for t in coord)
        b_mean = mean(t[w][0] for t in benign)
        b_worst = mean(t[w][1] for t in benign)
        print("%4ds  | %14.2f | %12.2f | %.2f mean / %.2f worst"
              % (w, a_un, a_co, b_mean, b_worst))
    print("-" * 70)
    print("read: can any window put uncoordinated-attack collisions clearly")
    print("above the WORST benign source? if not, the signal isn't separable.")


if __name__ == "__main__":
    main()
