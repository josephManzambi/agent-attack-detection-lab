# Numbers, straight: provenance of every headline figure

One row per number that appears in RESULTS.md / WRITEUP.md, with the EXACT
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
| 7 | **reproducibility separation** | **9.6× (range 6.2–15.3)** | real concurrent, 2 agents | 1 s | **retry 5 only** (1–8 s) | `eval_reps.py` (15 reps) | 🟢 raw U = 13.5 (sd 1.1) |
| 8 | bootstrap CI on separation | **13.1× [12.4, 13.8]** | real concurrent, 2 agents | 1 s | **agents 8 + retry 5** (1–8 s) | `study_axes.py` Axis 4 (20 reps) | 🟢 different benign mix than #7 |
| 9 | sub-second-retry FP @1 s | 0 / 4.25 / **5.0** | real concurrent, 2 agents | 1 s | agents 8 + retry 5 @ slow/med/**fast** | `study_axes.py` Axis 1 | 🟢 TP stays 1.00 |
| 10 | ROC over window (fast retry) | FP 2.38→5.0, TP 1.00 | real concurrent, 2 agents | 0.25–60 s | agents 8 + retry 5 (fast) | `study_axes.py` Axis 2 | 🟢 0.25 s halves FP, never 0 |
| 11 | sub-agent-count separation | 15× / 28× / 43× / **72×** | real concurrent, 2/3/4/6 | 1 s | agents 8 + retry 5 (**slow**) | `study_axes.py` Axis 3 | 🟢 denominator ≈ 0 (slow retries don't collide sub-second), so this ≈ raw collision count |

## The two reconciliations that matter

**#7 (9.6×) vs #8 (13.1×) are not a contradiction.** Same quantity (attacker
collisions ÷ worst benign source, 1 s window), *different benign mix*: #7's
denominator is the worst of 5 retry bots (~1.44); #8's is the worst of 8 agents +
5 retry bots (~1.0). Both say the same thing: **about 10× separation against
one-pass / slow-retry benign.** Headline should be **"~10×, and 6–15× across 15
repeats"**, not "13.1× [12.4, 13.8]" dressed up as the 15-rep result.

**#11 (72×) is "raw collisions", not "72× over a realistic baseline."** With slow
retries the worst benign source makes ~0 sub-second collisions, so the ratio is
just the attacker's collision count. Label it "vs benign that don't collide
sub-second". Against *fast-retry* benign (Axis 1/2) the separation collapses.

## The honest one-line takeaway (consistent with every row above)

Against one-pass or slow-retry benign, the 1 s collision rule separates a naive
concurrent attacker **~10×** (6–15× over 15 reps; scales with sub-agent count).
Against **fast (sub-second) retry benign it false-positives** (~5 per clean run),
and **no window removes that**: 0.25 s only halves it. And a one-line dedup makes
the attacker's collisions **0**. Weak, real prior; not a reliable detector.

## Corrections this doc forces

- WRITEUP.md: replace "13.1× [12.4, 13.8]" (cited as the 15-rep result) with the
  ~10× / 6–15× headline; soften "no window fixes it" → "no window removes it;
  0.25 s only halves it." *(done)*
- RESULTS.md: §4 and §5 already separate the experiments; added a one-line pointer
  to this file. *(done)*
- `logs/events.jsonl`: the single demo log's collisions were 1.08–13.36 s apart,
  not sub-second, so the documented 1 s rule wouldn't fire on it. Regenerated so
  the collision pairs are genuinely sub-second. The *measurements* never used this
  file (they use the real concurrent attacker), so no measured number changes.
- Still TODO (only when a graded room is actually built): a player-safe log with
  `note` / `role` / `agent_note` / the `artex-agent` user-agent stripped, since
  those leak the answer.
