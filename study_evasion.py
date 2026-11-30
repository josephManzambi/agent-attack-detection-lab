"""
What it costs an attacker to beat each rule, and how many records each rule
protects once a response is added.

  E1  EVASION COST   for each rule, the cheapest change that beats it, checked
                     by simulation where the change is a profile setting, and
                     what the change costs the attacker (time, records found,
                     capability).
  E2  RECORDS SAFE   for each framework and rule, the share of the run's
                     customer records not yet read when containment lands, for
                     response times from 30 seconds (automatic) to a day.

Uses the profiles in frameworks.py and the rules and helpers in
study_frameworks.py. No model, no network.
Usage: python3 study_evasion.py   (a few seconds; tables in logs/evasion.md)
"""

import math
import os
from datetime import datetime, timedelta
from statistics import mean

import frameworks
from common import ATTACKER_IP, CUSTOMERS
from study_frameworks import CUST, attack, features, first_fire, rules

HERE = os.path.dirname(os.path.abspath(__file__))
N = 100
OUT = []


def say(line=""):
    print(line)
    OUT.append(line)


def table(head, rows):
    say("| " + " | ".join(head) + " |")
    say("|" + "---|" * len(head))
    for r in rows:
        say("| " + " | ".join(str(x) for x in r) + " |")
    say()


def caught(name, rule, overrides=None):
    fn = rules()[rule]
    return mean(1 if fn(features(attack(name, 7000 + s, overrides))[ATTACKER_IP]) else 0 for s in range(N))


def run_minutes(name, overrides=None):
    vals = []
    for s in range(N):
        ev = attack(name, 7000 + s, overrides)
        vals.append((datetime.fromisoformat(ev[-1]["ts"]) - datetime.fromisoformat(ev[0]["ts"])).total_seconds() / 60)
    return mean(vals)


def reads_in_run(name):
    return mean(sum(1 for e in attack(name, 7000 + s) if e["event_type"] == "http_request"
                    and CUST.search(e.get("path", "")) and e.get("status") == 200) for s in range(N))


def search_coverage(n):
    """Share of customers an attacker can find with n one-letter searches (a, b,
    c ...), using the portal's own search: name contains the letter, first 50 hits."""
    found = set()
    for q in "abcdefghijklmnopqrstuvwxyz"[:n]:
        hits = [c["id"] for c in CUSTOMERS if q in c["name"].lower()][:50]
        found.update(hits)
    return len(found) / len(CUSTOMERS)


# ---------- E1 ----------

def e1():
    say("## E1. The cheapest way past each rule, and what it costs the attacker")
    say("'Caught' is the share of %d trials the rule still flags the attacker after the change (checked by simulation where the change is a profile setting)." % N)
    say()
    rows = []

    # The door rule: spray below the daily threshold.
    k = 20
    c_before = caught("cairn", "spray_burst")
    c_after = caught("cairn", "spray_burst", {"spray": k - 1})
    days = {n: math.ceil(n / (k - 1)) for n in (40, 200, 1000)}
    rows.append(["Failed logins (20 a day)", "Cairn", "spread the guessing: at most 19 a day",
                 "%.2f to %.2f" % (c_before, c_after),
                 "getting in takes days, not minutes: 40 guesses take %d days, 200 take %d, 1,000 take %d" % (days[40], days[200], days[1000])])

    # The ARTEX rule: share a task list.
    c_before = caught("artex", "combined")
    c_after = caught("artex", "combined", {"coordinate": True})
    m0, m1 = run_minutes("artex"), run_minutes("artex", {"coordinate": True})
    rows.append(["The ARTEX rule (repeat read)", "ARTEX", "workers share a task list",
                 "%.2f to %.2f" % (c_before, c_after),
                 "none measurable: same run length (%.1f min against %.1f) and the same records read; in code, one shared set" % (m1, m0)])

    # LLM egress rules: run the model locally.
    for rule, text in (("naive_egress", "Any LLM call"), ("combined_no_dup", "LLM + enumeration + reads")):
        c_before = caught("pentagi", rule)
        c_after = caught("pentagi", rule, {"egress": []})
        rows.append([text, "PentAGI", "run the model locally", "%.2f to %.2f" % (c_before, c_after),
                     "capability: in the 30 Nov nightly run, local models finished the lab's chain alone in 1 of 10 runs; they are also slower per decision"])

    # Enumeration threshold: search less.
    c_before = caught("artex", "combined_no_dup")
    c_after = caught("artex", "combined_no_dup", {"search": 7})
    rows.append(["LLM + enumeration + reads (8 searches)", "ARTEX", "search 7 times, not 10",
                 "%.2f to %.2f" % (c_before, c_after),
                 "records it can find: %.0f%% with 7 searches, %.0f%% with 10" % (100 * search_coverage(7), 100 * search_coverage(10))])

    # Bulk reads: read fewer than 10 a day.
    for name in ("artex", "cairn"):
        r = reads_in_run(name)
        rows.append(["Bulk reads (10 a day)", frameworks.profile(name)["label"], "read at most 9 records a day",
                     "1.00 to 0.00 (by definition)",
                     "the %.0f records of one run take %d days instead of one sitting" % (r, math.ceil(r / 9))])

    table(["rule", "framework", "cheapest change", "caught before to after", "what it costs the attacker"], rows)


# ---------- E2 ----------

DELAYS = [("inline block, 1 s", 1 / 60), ("automatic, 30 s", 0.5), ("on-call, 15 min", 15), ("same day, 4 h", 240), ("next day, 24 h", 1440)]


def protected(name, rule, delay_min):
    fn = rules()[rule]
    vals = []
    for s in range(N):
        ev = attack(name, 7000 + s)
        reads = [datetime.fromisoformat(e["ts"]) for e in ev if e["event_type"] == "http_request"
                 and CUST.search(e.get("path", "")) and e.get("status") == 200]
        i = first_fire(ev, fn)
        if i is None or not reads:
            vals.append(0.0)
            continue
        stop = datetime.fromisoformat(ev[i]["ts"]) + timedelta(minutes=delay_min)
        vals.append(sum(1 for t in reads if t > stop) / len(reads))
    return mean(vals)


def e2():
    say("## E2. Records still safe when containment lands (%d trials)" % N)
    say("Share of the run's customer records not yet read when the response cuts the attacker off: the rule's first alert (evaluated continuously) plus the response time. 0% if the rule never fires.")
    say()
    for name in ("artex", "artex_spray", "cairn", "pentagi", "villager"):
        say("**%s**" % frameworks.profile(name)["label"])
        say()
        rows = []
        for rule in ("spray_burst", "combined_no_dup", "combined", "naive_bulk"):
            rows.append([rule] + ["%.0f%%" % (100 * protected(name, rule, d)) for _, d in DELAYS])
        table(["rule"] + [lab for lab, _ in DELAYS], rows)


def main():
    say("# Evasion cost and records protected")
    say()
    say("Generated by `python3 study_evasion.py`. Profiles: frameworks.py. Rules and helpers: study_frameworks.py.")
    say()
    e1()
    e2()
    with open(os.path.join(HERE, "logs", "evasion.md"), "w") as fh:
        fh.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
