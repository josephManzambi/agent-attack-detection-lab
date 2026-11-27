"""
Deep detection axes: pushing every axis toward a fully-explained 10/10.

AXIS 1  RETRY REALISM  does the 1s-window collision rule survive benign agents
        whose retries fire SUB-SECOND (real SDK behaviour)?  (the acid test)
AXIS 2  ROC            sweep the collision window; plot catch rate vs false
        alarms, so we show the whole trade-off, not one operating point.
AXIS 3  SUB-AGENTS     ARTEX runs six sub-agents; how does the natural collision
        rate (and separability) scale with 2,3,4,6 concurrent agents?
AXIS 4  CONFIDENCE     bootstrap 95% intervals on the 1s separation, so the
        headline number has error bars.

All synthetic, localhost. Each axis prints a table and writes a report section.
Reproduce: python3 study_axes.py
"""

import os
import random
import statistics as st
import threading

import baseline
from common import EventSink, ATTACKER_IP
from portal import make_server
from emergent import run_emergent, collisions_within

HERE = os.path.dirname(os.path.abspath(__file__))
CUST = "/api/customers/"


def gen_events(seed, n_benign=8, n_retry=5, retry_gap=(0.05, 0.9),
               n_agents=2, coordinate=False):
    """One full scenario: a live emergent attack + benign agents + retry bots.
    Per-src timing is what matters, so attacker 'now' timestamps and benign
    day-timestamps never interfere."""
    sink = EventSink()
    srv = make_server(sink)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        run_emergent(sink, coordinate=coordinate, seed=seed, n_agents=n_agents)
    finally:
        srv.shutdown()
    baseline.benign_agents(sink, count=n_benign, seed=seed + 1000)
    baseline.benign_retry_bots(sink, count=n_retry, seed=seed + 2000,
                               retry_gap=retry_gap)
    return sink.all()


def _feat(events):
    import re
    srch = re.compile(r"/api/search\?q=([^&]*)")
    f = {}
    for e in events:
        s = e.get("src_ip")
        if not s:
            continue
        d = f.setdefault(s, {"egress": 0, "searches": set(), "reads": 0})
        if e["event_type"] == "egress":
            d["egress"] += 1
        elif e["event_type"] == "http_request":
            if CUST in e.get("path", ""):
                d["reads"] += 1
            m = srch.search(e.get("path", ""))
            if m:
                d["searches"].add(m.group(1))
    return f


def flagged(events, window_s, min_search=8, min_reads=5):
    """Combined rule at a chosen collision window: LLM egress + search
    enumeration + record reads + a same-id re-read within window_s."""
    f = _feat(events)
    out = set()
    for s, d in f.items():
        if (d["egress"] >= 1 and len(d["searches"]) >= min_search
                and d["reads"] >= min_reads
                and collisions_within(events, s, window_s) >= 1):
            out.add(s)
    return out


def tp_fp(events, window_s):
    fl = flagged(events, window_s)
    return (1 if ATTACKER_IP in fl else 0, len(fl - {ATTACKER_IP}))


# ---------------------------------------------------------------- AXIS 1
def axis_retry_realism(rep, T=8):
    rep.append("### Axis 1: does a sub-second retry break the 1s window?\n")
    rep.append("Benign retry bots re-read a record after a gap. We vary that gap "
               "and read TP/FP for the 1s-window rule (benign=8, retry bots=5).\n\n")
    rep.append("| retry gap | TP rate | mean false positives |\n|---|---|---|\n")
    speeds = [("slow 1-8s", (1.0, 8.0)), ("medium 0.5-2s", (0.5, 2.0)),
              ("fast 0.05-0.9s (real SDK)", (0.05, 0.9))]
    worst = None
    for label, gap in speeds:
        tps, fps = [], []
        for s in range(T):
            ev = gen_events(3000 + s, retry_gap=gap)
            tp, fp = tp_fp(ev, 1.0)
            tps.append(tp); fps.append(fp)
        rep.append("| %s | %.2f | %.2f |\n" % (label, st.mean(tps), st.mean(fps)))
        if "fast" in label:
            worst = st.mean(fps)
    rep.append("\n**Reading:** if the fast (sub-second) row drives FP above ~0, the "
               "1s window does **not** survive real retry traffic: the honest "
               "limit. (fast-retry mean FP = %.2f)\n\n" % (worst or 0))


# ---------------------------------------------------------------- AXIS 2
def axis_roc(rep, T=8):
    rep.append("### Axis 2: ROC: the window trade-off\n")
    rep.append("Fast (sub-second) retry benign present. Sweep the collision "
               "window; a good detector keeps TP high and FP low.\n\n")
    rep.append("| window | TP rate | mean FP |\n|---|---|---|\n")
    cache = [gen_events(4000 + s) for s in range(T)]
    for w in [0.25, 0.5, 1, 2, 5, 30, 60]:
        rows = [tp_fp(ev, w) for ev in cache]
        rep.append("| %5.2fs | %.2f | %.2f |\n"
                   % (w, st.mean(r[0] for r in rows), st.mean(r[1] for r in rows)))
    rep.append("\n**Reading:** tighter windows cut benign-retry FP but risk missing "
               "a jittered attacker; wider windows catch more but false-alarm. The "
               "sweet spot (if any) is where TP stays 1 and FP stays near 0.\n\n")


# ---------------------------------------------------------------- AXIS 3
def axis_subagents(rep, T=8):
    rep.append("### Axis 3: more sub-agents (ARTEX runs six)\n")
    rep.append("Natural same-id collisions at the 1s window as the attacker's "
               "concurrent sub-agent count grows (benign=8, slow retries).\n\n")
    rep.append("| sub-agents | attacker collisions (1s) | worst benign | separation |\n"
               "|---|---|---|---|\n")
    for n in [2, 3, 4, 6]:
        a_col, b_worst = [], []
        for s in range(T):
            ev = gen_events(5000 + s, n_agents=n, retry_gap=(1.0, 8.0))
            a_col.append(collisions_within(ev, ATTACKER_IP, 1.0))
            bsrcs = {e["src_ip"] for e in ev if str(e.get("src_ip", "")).startswith("10.")}
            b_worst.append(max((collisions_within(ev, s2, 1.0) for s2 in bsrcs),
                               default=0))
        a, b = st.mean(a_col), st.mean(b_worst)
        rep.append("| %d | %.1f | %.2f | %.1fx |\n" % (n, a, b, a / max(b, 1)))
    rep.append("\n**Reading:** more sub-agents means more natural races, so the "
               "signal gets stronger against a *naive* attacker: but the one-line "
               "dedup still zeroes it regardless of count.\n\n")


# ---------------------------------------------------------------- AXIS 4
def axis_ci(rep, N=20):
    rep.append("### Axis 4: confidence interval on the 1s separation\n")
    seps = []
    for s in range(N):
        ev = gen_events(6000 + s, retry_gap=(1.0, 8.0))
        a = collisions_within(ev, ATTACKER_IP, 1.0)
        bsrcs = {e["src_ip"] for e in ev if str(e.get("src_ip", "")).startswith("10.")}
        b = max((collisions_within(ev, s2, 1.0) for s2 in bsrcs), default=0)
        seps.append(a / max(b, 1))
    rnd = random.Random(0)
    boots = [st.mean(rnd.choices(seps, k=len(seps))) for _ in range(2000)]
    boots.sort()
    lo, hi = boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots))]
    rep.append("Over %d scenarios: mean separation **%.1fx**, 95%% CI "
               "[%.1fx, %.1fx] (2000-sample bootstrap).\n\n"
               % (N, st.mean(seps), lo, hi))
    rep.append("**Reading:** the attacker's collision rate sits this many times "
               "above the worst benign source, with the error bar shown: so the "
               "headline isn't a single lucky run.\n\n")


def main():
    rep = ["# Deep detection axes: %s\n\n" % __import__("datetime").datetime.now()
           .isoformat(timespec="seconds"),
           "Synthetic, localhost. Every number has a plain reading and is "
           "reproducible via `python3 study_axes.py`.\n\n"]
    axis_retry_realism(rep)
    axis_roc(rep)
    axis_subagents(rep)
    axis_ci(rep)
    out = os.path.join(HERE, "logs", "nightly", "study_axes.md")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh:
        fh.write("".join(rep))
    print("".join(rep))
    print("-> " + out)


if __name__ == "__main__":
    main()
