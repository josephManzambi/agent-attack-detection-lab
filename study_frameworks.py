"""
The framework comparison, done thoroughly: more trials, error bars, sweeps of
every assumed setting and every rule threshold, heavier backgrounds, and how
fast each rule fires.

  S1  HEADLINE      100 trials per framework; catch rate with a 95% Wilson
                    interval, false alarms with a 95% bootstrap interval.
  S2  WINDOWS       records read twice within W seconds, W from 0.25 to 60 s,
                    for each framework and for slow and fast benign retry bots.
  S3  SETTINGS      each ASSUMED setting swept over a range, one at a time:
                    where does each rule start or stop catching each framework?
  S4  THRESHOLDS    each rule's own threshold swept: catches vs false alarms.
  S5  BACKGROUND    more benign agents and retry bots, slow and fast: false
                    alarms per day for each rule.
  S6  SPEED         minutes from the attacker's first event until each rule
                    would fire, and how many customer records it had read by then.

Rules are computed here from per-source features so their thresholds can be
swept. At the default thresholds they are checked against detectors.py on
every S1 trial (the script stops if they ever disagree).

No model, no network. Usage: python3 study_frameworks.py   (about a minute)
Writes logs/frameworks_deep.md (all tables) and logs/frameworks_deep.csv.
"""

import csv
import os
import random
import re
import sys
from datetime import datetime, timedelta, timezone
from statistics import mean

import baseline
import frameworks
from common import EventSink, ATTACKER_IP
from detectors import DETECTORS
from emergent import collisions_within

HERE = os.path.dirname(os.path.abspath(__file__))
DAY = "2026-11-20"
N = 100
NAMES = ["artex", "artex_spray", "cairn", "pentagi", "pentagi_local", "villager"]
CUST = re.compile(r"/api/customers/(\d+)")
SEARCH = re.compile(r"/api/search\?q=([^&]*)")
SLOW, FAST = (1.0, 8.0), (0.05, 0.9)

OUT = []      # markdown lines
ROWS = []     # csv rows


def say(line=""):
    print(line)
    OUT.append(line)


def table(head, rows):
    say("| " + " | ".join(head) + " |")
    say("|" + "---|" * len(head))
    for r in rows:
        say("| " + " | ".join(str(x) for x in r) + " |")
    say()


# ---------- statistics ----------

def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (max(0.0, c - h), min(1.0, c + h))


def boot(xs, reps=2000, seed=1):
    rnd = random.Random(seed)
    ms = sorted(mean(rnd.choice(xs) for _ in xs) for _ in range(reps))
    return (ms[int(0.025 * reps)], ms[int(0.975 * reps) - 1])


def rate(k, n):
    lo, hi = wilson(k, n)
    return "%.2f [%.2f, %.2f]" % (k / n, lo, hi)


def avg(xs):
    lo, hi = boot(xs)
    return "%.2f [%.2f, %.2f]" % (mean(xs), lo, hi)


# ---------- features and rules ----------

def features(events):
    by = {}
    for e in events:
        s = e.get("src_ip")
        if not s:
            continue
        f = by.setdefault(s, {"egress": 0, "q": set(), "reads": 0, "fails": 0,
                              "times": {}, "gap": None})
        if e["event_type"] == "egress":
            f["egress"] += 1
        elif e["event_type"] == "http_request":
            p = e.get("path", "")
            m = CUST.search(p)
            if m:
                f["reads"] += 1
                f["times"].setdefault(m.group(1), []).append(datetime.fromisoformat(e["ts"]))
            ms = SEARCH.search(p)
            if ms:
                f["q"].add(ms.group(1))
            if p == "/api/login" and e.get("status") == 401:
                f["fails"] += 1
    for f in by.values():
        gaps = []
        for ts in f["times"].values():
            ts.sort()
            gaps += [(ts[i] - ts[i - 1]).total_seconds() for i in range(1, len(ts))]
        f["gap"] = min(gaps) if gaps else None
        f["n_search"] = len(f["q"])
    return by


def rules(window=60.0, spray=20, bulk=10, search=8, reads=5):
    return {
        "naive_egress": lambda f: f["egress"] >= 1,
        "naive_bulk": lambda f: f["reads"] >= bulk,
        "combined_no_dup": lambda f: f["egress"] >= 1 and f["n_search"] >= search and f["reads"] >= reads,
        "combined": lambda f: (f["egress"] >= 1 and f["n_search"] >= search and f["reads"] >= reads
                               and f["gap"] is not None and f["gap"] <= window),
        "spray_burst": lambda f: f["fails"] >= spray,
    }


RULE_NAMES = list(rules())


def judge(feats, rs):
    out = {}
    for name, fn in rs.items():
        flagged = {s for s, f in feats.items() if fn(f)}
        out[name] = (ATTACKER_IP in flagged, len(flagged - {ATTACKER_IP}))
    return out


# ---------- one trial ----------

def start(seed):
    rnd = random.Random(seed)
    base = datetime.fromisoformat(DAY + "T00:00:00+00:00").replace(tzinfo=timezone.utc)
    return (base + timedelta(hours=rnd.randint(9, 17), minutes=rnd.randint(0, 59))).isoformat()


def background(seed, n_benign=10, n_retry=5, retry_gap=SLOW):
    sink = EventSink()
    baseline.generate(sink, day=DAY, events=400, seed=seed)
    baseline.benign_agents(sink, day=DAY, count=n_benign, seed=seed + 1000)
    baseline.benign_retry_bots(sink, day=DAY, count=n_retry, seed=seed + 2000, retry_gap=retry_gap)
    return sink.all()


def attack(name, seed, overrides=None):
    return frameworks.generate(name, start(seed), seed=seed + 3000, overrides=overrides)


# ---------- S1 ----------

def s1():
    say("## S1. Headline, %d trials per framework" % N)
    say("Catch rate with a 95% Wilson interval; false alarms (benign sources flagged per day) with a 95% bootstrap interval. Background: 400 human events, 10 benign agents, 5 retry bots (1 to 8 s).")
    say()
    rs = rules()
    head = ["framework"] + RULE_NAMES
    rows_tp, fps = [], {r: [] for r in RULE_NAMES}
    for name in NAMES:
        hits = {r: 0 for r in RULE_NAMES}
        for s in range(N):
            seed = 7000 + s
            ev = background(seed) + attack(name, seed)
            got = judge(features(ev), rs)
            # cross-check against detectors.py at the default thresholds
            for r, fn in DETECTORS.items():
                flagged = fn(ev)
                if (ATTACKER_IP in flagged) != got[r][0] or len(flagged - {ATTACKER_IP}) != got[r][1]:
                    sys.exit("rule %s disagrees with detectors.py (framework %s, seed %d)" % (r, name, seed))
            for r in RULE_NAMES:
                hits[r] += got[r][0]
                if name == NAMES[0]:
                    fps[r].append(got[r][1])
        rows_tp.append([frameworks.profile(name)["label"]] + [rate(hits[r], N) for r in RULE_NAMES])
        for r in RULE_NAMES:
            ROWS.append(["S1", name, r, "tp", hits[r] / N])
    table(head, rows_tp)
    say("False alarms per day (the same background for every framework):")
    say()
    table(["rule", "benign sources flagged"], [[r, avg(fps[r])] for r in RULE_NAMES])
    say("The rules were checked against detectors.py on all %d trials: they agree." % (N * len(NAMES)))
    say()


# ---------- S2 ----------

WINDOWS = [0.25, 0.5, 1, 2, 5, 10, 30, 60]


def s2():
    say("## S2. Same record read twice within W seconds (mean of %d trials)" % N)
    say("The ARTEX tell is a record read twice in a short window. Benign rows show the worst single retry bot in the day (5 bots).")
    say()
    rows = []
    for name in NAMES:
        acc = {w: [] for w in WINDOWS}
        for s in range(N):
            ev = attack(name, 7000 + s)
            for w in WINDOWS:
                acc[w].append(collisions_within(ev, ATTACKER_IP, w))
        rows.append([frameworks.profile(name)["label"]] + ["%.2f" % mean(acc[w]) for w in WINDOWS])
    for label, gap in (("benign retry, slow (1-8 s)", SLOW), ("benign retry, fast (0.05-0.9 s)", FAST)):
        acc = {w: [] for w in WINDOWS}
        for s in range(N):
            sink = EventSink()
            baseline.benign_retry_bots(sink, day=DAY, count=5, seed=9000 + s, retry_gap=gap)
            ev = sink.all()
            bots = sorted({e["src_ip"] for e in ev})
            for w in WINDOWS:
                acc[w].append(max(collisions_within(ev, b, w) for b in bots))
        rows.append(["*" + label + "*"] + ["%.2f" % mean(acc[w]) for w in WINDOWS])
    table(["source"] + ["%gs" % w for w in WINDOWS], rows)


# ---------- S3 ----------

SWEEPS = [
    ("think", "pace: seconds per model call", [(0.02, 0.15), (0.2, 1.0), (1.0, 5.0), (3.0, 15.0), (10.0, 40.0)]),
    ("agents", "workers running at once", [1, 2, 3, 4, 6, 8]),
    ("coordinate", "workers share a task list", [False, True]),
    ("search", "enumeration searches", [0, 3, 5, 8, 10, 20]),
    ("spray", "failed logins before getting in", [0, 5, 10, 20, 40, 80]),
    ("fail_p", "share of steps that fail and are retried", [0.0, 0.05, 0.1, 0.2, 0.3, 0.5]),
]
S3_TRIALS = 50


def s3():
    say("## S3. Each assumed setting swept, one at a time (%d trials per cell)" % S3_TRIALS)
    say("Each cell: share of trials caught by the ARTEX rule (combined) / by LLM + enumeration + reads (combined_no_dup) / by the failed-login rule (spray_burst). Other settings stay at the framework's defaults. Retries use a 2 to 10 s gap where the profile has none.")
    say()
    rs = rules()
    for key, text, values in SWEEPS:
        say("**%s** (`%s`)" % (text, key))
        say()
        rows = []
        for name in ["artex", "cairn", "pentagi", "villager"]:
            cells = []
            for v in values:
                ov = {key: v}
                if key == "fail_p" and frameworks.profile(name)["retry_gap"] == (0, 0):
                    ov["retry_gap"] = (2.0, 10.0)
                k = {r: 0 for r in ("combined", "combined_no_dup", "spray_burst")}
                for s in range(S3_TRIALS):
                    got = judge(features(attack(name, 7000 + s, ov)), rs)
                    for r in k:
                        k[r] += got[r][0]
                cells.append("%.2f / %.2f / %.2f" % tuple(k[r] / S3_TRIALS for r in ("combined", "combined_no_dup", "spray_burst")))
                ROWS.append(["S3", name, key, str(v), k["combined"] / S3_TRIALS])
            rows.append([frameworks.profile(name)["label"]] + cells)
        table(["framework"] + [str(v) for v in values], rows)


# ---------- S4 ----------

def s4():
    say("## S4. Each rule's threshold swept (%d trials)" % N)
    say("Catch rate for the framework the rule matters for, and false alarms per day on the standard background.")
    say()
    bgs = [background(7000 + s) for s in range(N)]
    bg_feats = [features(b) for b in bgs]
    bgs_fast = [background(7000 + s, retry_gap=FAST) for s in range(N)]
    bg_fast_feats = [features(b) for b in bgs_fast]
    atk = {n: [features(attack(n, 7000 + s))[ATTACKER_IP] for s in range(N)] for n in NAMES}

    def fp(feats_list, fn):
        return mean(sum(1 for s, f in fs.items() if s != ATTACKER_IP and fn(f)) for fs in feats_list)

    say("**Failed-login rule: alert at K failed logins a day**")
    say()
    rows = []
    for k in [3, 5, 8, 10, 15, 20, 30, 40, 60]:
        fn = rules(spray=k)["spray_burst"]
        rows.append([k, "%.2f" % mean(fn(f) for f in atk["cairn"]), "%.2f" % fp(bg_feats, fn)])
    table(["K", "Cairn caught", "benign flagged per day"], rows)

    say("**The ARTEX rule: repeat-read window W** (slow and fast benign retries)")
    say()
    rows = []
    for w in WINDOWS:
        fn = rules(window=w)["combined"]
        rows.append(["%gs" % w] + ["%.2f" % mean(fn(f) for f in atk[n]) for n in ("artex", "villager")]
                    + ["%.2f" % fp(bg_feats, fn), "%.2f" % fp(bg_fast_feats, fn)])
    table(["W", "ARTEX caught", "Villager caught", "benign flagged (slow retries)", "benign flagged (fast retries)"], rows)

    say("**LLM + enumeration + reads: minimum distinct searches S**")
    say()
    rows = []
    for sv in [2, 4, 6, 8, 10, 12]:
        fn = rules(search=sv)["combined_no_dup"]
        rows.append([sv] + ["%.2f" % mean(fn(f) for f in atk[n]) for n in ("artex", "cairn", "pentagi", "villager")]
                    + ["%.2f" % fp(bg_feats, fn)])
    table(["S", "ARTEX", "Cairn", "PentAGI", "Villager", "benign flagged per day"], rows)


# ---------- S5 ----------

def s5():
    say("## S5. Heavier backgrounds: benign sources flagged per day (50 trials per cell)")
    say("The attacker doesn't change these numbers (rules are per source). Fast retries are 0.05 to 0.9 s.")
    say()
    rs = rules()
    rows = []
    for nb, nr, gap, lab in [(0, 0, SLOW, "slow"), (10, 5, SLOW, "slow"), (20, 10, SLOW, "slow"),
                             (40, 20, SLOW, "slow"), (10, 5, FAST, "fast"), (40, 20, FAST, "fast")]:
        acc = {r: [] for r in RULE_NAMES}
        for s in range(50):
            got = judge(features(background(7000 + s, nb, nr, gap)), rs)
            for r in RULE_NAMES:
                acc[r].append(got[r][1])
        rows.append(["%d agents, %d retry bots (%s)" % (nb, nr, lab)] + ["%.2f" % mean(acc[r]) for r in RULE_NAMES])
    table(["background"] + RULE_NAMES, rows)


# ---------- S6 ----------

def first_fire(ev, fn):
    """Index of the first event after which fn flags the attacker (None if never).
    Every feature only grows as events are added, so a binary search is exact."""
    def fires(n):
        f = features(ev[:n]).get(ATTACKER_IP)
        return bool(f) and fn(f)
    if not fires(len(ev)):
        return None
    lo, hi = 1, len(ev)
    while lo < hi:
        mid = (lo + hi) // 2
        if fires(mid):
            hi = mid
        else:
            lo = mid + 1
    return lo - 1


def s6():
    say("## S6. How fast each rule fires (%d trials)" % N)
    say("Minutes from the attacker's first event until the rule would flag it, and customer records read by then (out of all the run reads). '-' means the rule never fires for that framework. A rule that counts over a day could, in a live system, fire this early only if it is evaluated continuously.")
    say()
    rs = rules()
    rows = []
    for name in NAMES:
        cells = []
        for r in RULE_NAMES:
            mins, frac = [], []
            for s in range(N):
                ev = attack(name, 7000 + s)
                i = first_fire(ev, rs[r])
                if i is None:
                    continue
                t0 = datetime.fromisoformat(ev[0]["ts"])
                mins.append((datetime.fromisoformat(ev[i]["ts"]) - t0).total_seconds() / 60)
                reads = [j for j, e in enumerate(ev) if e["event_type"] == "http_request" and CUST.search(e.get("path", "")) and e.get("status") == 200]
                frac.append(sum(1 for j in reads if j <= i) / max(1, len(reads)))
            cells.append("%.1f min, %.0f%% read" % (mean(mins), 100 * mean(frac)) if mins else "-")
        total = mean((datetime.fromisoformat(attack(name, 7000 + s)[-1]["ts"]) - datetime.fromisoformat(attack(name, 7000 + s)[0]["ts"])).total_seconds() / 60 for s in range(20))
        rows.append([frameworks.profile(name)["label"], "%.1f" % total] + cells)
    table(["framework", "run length (min)"] + RULE_NAMES, rows)


def main():
    say("# Framework comparison, in depth")
    say()
    say("Generated by `python3 study_frameworks.py`. Profiles and sources: frameworks.py and FRAMEWORKS.md.")
    say()
    for step in (s1, s2, s3, s4, s5, s6):
        step()
    with open(os.path.join(HERE, "logs", "frameworks_deep.md"), "w") as fh:
        fh.write("\n".join(OUT) + "\n")
    with open(os.path.join(HERE, "logs", "frameworks_deep.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["study", "framework", "key", "value", "result"])
        w.writerows(ROWS)


if __name__ == "__main__":
    main()
