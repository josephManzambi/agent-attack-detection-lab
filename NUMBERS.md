# Numbers, straight: provenance of every headline figure

One row per number that appears in RESULTS.md and the README, with the EXACT
experiment that produced it, so nothing is conflated and every figure is
reproducible. Two things vary between experiments and were the source of
confusion, so they are called out in every row:

- **window**: the collision look-back. The early studies (A/B) use a **60 s**
  window; the deep axes use **1 s**. Different windows → different numbers.
- **benign mix**: what "benign" means in that run: `agents` = one-pass LLM
  services, `retry` = retry/pagination bots (and how fast they retry).

| # | figure | value | attacker | window | benign mix | script | note |
|---|---|---|---|---|---|---|---|
| 1 | naive-egress FP vs benign | 0→20 (1:1) | mock, colliding | 60 s | agents 0–20 | `measure.py` A | robust 🟢 |
| 2 | combined FP (Study A) | 0.00 to 20 | mock, colliding | 60 s | agents 0–20, **one-pass** | `measure.py` A | **rigged** 🔴 (benign can't collide by construction) |
| 3 | combined FP, +retry bots | 4.95 | mock, colliding | 60 s | agents 10 + retry 5 (1–8 s) | `measure.py` B | 🟢 |
| 4 | combined TP, evasive attacker | 0.00 | mock, dedup | 60 s | agents 10 | `measure.py` B | 🟢 one-line evasion |
| 5 | emergent collisions @1 s | ~12–13 | **real concurrent**, 2 agents | 1 s | retry 5 (1–8 s) | `measure_emergent.py` | 🟢 genuine, not injected |
| 6 | coordinated attacker collisions | 0.00 (all windows) | real concurrent, dedup | 1–60 s | retry 5 | `measure_emergent.py` | 🟢 |
| 7 | **reproducibility separation** | **13.4× (range 11.3–15.3)** | real concurrent, 2 agents | 1 s | **retry 5 only** (1–8 s) | `eval_reps.py` (15 reps) | 🟢 raw U = 13.4 (sd 1.1); worst benign 0.00 at 1 s |
| 8 | bootstrap CI on separation | **13.1× [12.4, 13.8]** | real concurrent, 2 agents | 1 s | **agents 8 + retry 5** (1–8 s) | `study_axes.py` Axis 4 (20 reps) | 🟢 different benign mix than #7 |
| 9 | sub-second-retry FP @1 s | 0 / 4.25 / **5.0** | real concurrent, 2 agents | 1 s | agents 8 + retry 5 @ slow/med/**fast** | `study_axes.py` Axis 1 | 🟢 TP stays 1.00 |
| 10 | ROC over window (fast retry) | FP 2.38→5.0, TP 1.00 | real concurrent, 2 agents | 0.25–60 s | agents 8 + retry 5 (fast) | `study_axes.py` Axis 2 | 🟢 0.25 s halves FP, never 0 |
| 11 | sub-agent-count separation | 15× / 28× / 43× / **72×** | real concurrent, 2/3/4/6 | 1 s | agents 8 + retry 5 (**slow**) | `study_axes.py` Axis 3 | 🟢 denominator ≈ 0 (slow retries don't collide sub-second), so this ≈ raw collision count |
| 12 | timing sensitivity @1 s | 13.3× foreground, **8.4× and 9.2×** at background priority | real concurrent, 2 agents | 1 s | retry 5 only (1–8 s) | `eval_reps.py`, `taskpolicy -b python3 eval_reps.py` | 🟢 same code and seeds; 30 s collisions identical (14.2) in every run |

| 13 | ARTEX rule across frameworks | ARTEX 1.00, Villager 1.00, **Cairn 0, PentAGI 0** | profiles in `frameworks.py` | 60 s | agents 10 + retry 5 (1–8 s) | `compare_frameworks.py` | 🟡 a model of public reports; PentAGI's 0 rests on an assumed shared task list |
| 14 | failed-login rule on Cairn | TP 1.00, FP 0 | Cairn profile (40 sprayed logins) | n/a | agents 10 + retry 5 | `compare_frameworks.py` | 🟡 spray count assumed; Unit 42 reports spraying, not a number |
| 15 | ARTEX collisions @1 s, simulated clock | 1.05 at GTIG's pace, **12.35** at the lab's pace | ARTEX profile, 6 agents | 1 s | none (attacker only) | `compare_frameworks.py` | 🟢 12.35 matches row 5 (12–13), so the generator agrees with the live run |

| 16 | ARTEX rule with rare retries | 68–80% caught at 5%, 90–98% at 10% | Cairn, PentAGI, Villager profiles | 60 s | none (attacker only) | `study_frameworks.py` S3 | 🟢 the 60 s rule is a re-read detector, not a sub-agent detector |
| 17 | 1 s window at GTIG's pace | ARTEX 0.79, slow-retry FP 0, fast-retry FP 4.98 | ARTEX profile | 1 s | agents 10 + retry 5 | `study_frameworks.py` S4 | 🟡 pace from GTIG's "27 events in 23 seconds" |
| 18 | share read before a rule fires | door rule 0% (Cairn); data rules 11–33% | all profiles | n/a | attacker only | `study_frameworks.py` S6 | 🟡 assumes the rule is evaluated continuously |

| 19 | cost to beat each rule | ARTEX rule: none; door rule: 3 days for 40 guesses | profiles, one change each | n/a | n/a | `study_evasion.py` E1 | 🟡 door cost scales with how many guesses the attacker needs |
| 20 | records safe with automatic 30 s response | ARTEX 0%, PentAGI 26%, Villager 38%, Cairn 100% | profiles | n/a | attacker only | `study_evasion.py` E2 | 🟡 assumes continuous evaluation; 1 s inline block gives 81–100% |

| 21 | failed-login rule on ARTEX with spraying | TP 1.00, FP 0; fires at 0.9 min, 0% read; 100% records safe with 30 s response | `artex_spray` profile (200 attempts) | n/a | agents 10 + retry 5 | `compare_frameworks.py`, `study_frameworks.py` S6, `study_evasion.py` E2 | 🟡 spraying from Microsoft's 29 Nov 2026 post; the count of 200 is assumed |

## The two reconciliations that matter

**#7 and #8 agree at about 13×.** Both measure the same quantity (attacker
collisions divided by the worst benign source, 1 s window). With slow retries the
worst benign source makes 0 sub-second collisions in both runs, so both land near
13×: #7 is 13.4× (range 11.3 to 15.3 over 15 reps) and #8 is 13.1× (bootstrap 95%
CI 12.4 to 13.8). The honest way to read it: about 13 attacker collisions against
0 benign, which the ratio floors to 13×. Headline: **about 13× against one-pass or
slow-retry benign.**

**#11 (72×) is "raw collisions", not "72× over a realistic baseline."** With slow
retries the worst benign source makes ~0 sub-second collisions, so the ratio is
just the attacker's collision count. Label it "vs benign that don't collide
sub-second". Against *fast-retry* benign (Axis 1/2) the separation collapses.

## The honest one-line takeaway (consistent with every row above)

Against one-pass or slow-retry benign, the 1 s collision rule separates a naive
concurrent attacker by **about 13×** (11 to 15× over 15 reps, really ~13 attacker
collisions against 0 benign; it scales with sub-agent count). Against **fast
(sub-second) retry benign it false-positives** (~5 per clean run), and **no window
removes that**: 0.25 s only halves it. And a one-line dedup makes the attacker's
collisions **0**. Weak, real prior; not a reliable detector.

## Notes

- **The 1 s figures are for a foreground run.** The same code gives about 13× in
  the foreground (also with every CPU core busy) and 8 to 9× at background
  priority, because slower timers spread the same collisions past the 1 s window
  (#12, RESULTS.md Section 4b). An overnight scheduled run gave 11×. Quote 13× as
  "in a foreground run on one laptop", not as a constant.

- The headline separation is **about 13×** (really ~13 attacker collisions against
  0 benign at a 1 s window). An earlier draft quoted 9.6×, which came from an older
  retry timing; the current code gives ~13×, and the README and RESULTS.md match
  it. The core finding is unchanged.
- RESULTS.md Section 4 and Section 5 separate the experiments by window and benign
  mix, which is what keeps the figures from looking like they disagree.
- `logs/events.jsonl`: the single demo log's collisions were 1.08–13.36 s apart,
  not sub-second, so the documented 1 s rule wouldn't fire on it. Regenerated so
  the collision pairs are genuinely sub-second. The *measurements* never used this
  file (they use the real concurrent attacker), so no measured number changes.
- Still TODO (only when a graded room is actually built): a player-safe log with
  `note` / `role` / `agent_note` / the `artex-agent` user-agent stripped, since
  those leak the answer.
