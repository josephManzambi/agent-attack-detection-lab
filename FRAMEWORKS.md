# Beyond ARTEX: do the same detections work on other frameworks?

ARTEX is the best documented agentic offensive framework, but not the only one.
Google, Unit 42 and Italy's national CSIRT have all reported others used in real
attacks in 2026. This page tests whether what the lab learned about ARTEX holds
for four of them.

```bash
python3 compare_frameworks.py     # under a second, no model, no network
```

## What was compared, and where each shape comes from

`frameworks.py` turns public reporting about each framework into a few settings.
Each setting is marked in the code as **SOURCE** (taken from a named report) or
**ASSUMED** (the report doesn't say, so a plain default was picked).

| Framework | Workers | Share a task list? | Model calls go to | Way in | Scanning | Source |
|---|---|---|---|---|---|---|
| **ARTEX** | 6 sub-agents | **No**, they "overwrite one another" | DeepSeek and other APIs | Stolen credentials | 500+ fuzzing requests | GTIG, 30 Oct 2026 |
| **ARTEX, password spraying** | Same | Same | Same | **Password spraying**, "failed sign-ins about a second apart" | Same | Microsoft, 29 Nov 2026 |
| **Cairn** | 1 worker per operation | **Yes**, a shared board of "immutable facts" | Zhipu GLM, DeepSeek | **Password spraying**, brute force | Not named | Unit 42, 12 Nov 2026 |
| **PentAGI** | A team (count not given) | Assumed yes ("Flows" of planned steps) | Cloud **or local** models | Not described | nmap, SQLmap | GTIG, 30 Oct 2026 |
| **Villager** | Parallel subtasks | Yes, a task manager tracks them | DeepSeek | Not described | Kali tools | Straiker, 11 Sep 2025 |

Not included: HexStrike AI, exploit_agent, CyberStrikeAI and Agent Zero. They
are named in the same reports, but none of the sources we could read describes
how their activity looks in logs.

Every run uses the same hard background as Study B in `measure.py`: a normal day
of 400 human events, 10 benign AI agents and 5 retry bots, 20 trials each.

## The result

**One run of each framework (mean of 20 trials)**

| Framework | Minutes | Requests | Model calls seen | Failed logins | Same record twice within 1 s | within 30 s |
|---|---|---|---|---|---|---|
| ARTEX | 1.5 | 548 | 48 | 0 | 1.05 | 12.35 |
| ARTEX, password spraying | 4.3 | 748 | 48 | 200 | 1.10 | 11.95 |
| Cairn | 53.6 | 82 | 84 | 40 | 0 | 0 |
| PentAGI | 2.2 | 342 | 42 | 0 | 0 | 0 |
| PentAGI, local model | 2.2 | 342 | **0** | 0 | 0 | 0 |
| Villager | 2.1 | 153 | 53 | 0 | 0 | 9.25 |
| *Worst benign retry bot* | | | | | *0* | *6.3* |

**Detection: share of trials the attacker is caught / benign sources wrongly flagged**

| Framework | Any LLM call | Bulk reads | LLM + enumeration + reads | ...plus a repeat read (the ARTEX rule) | 20+ failed logins |
|---|---|---|---|---|---|
| ARTEX | 1.00 / 15 | 1.00 / 18.2 | 1.00 / 10 | **1.00** / 5 | 0 / 0 |
| ARTEX, password spraying | 1.00 / 15 | 1.00 / 18.2 | 1.00 / 10 | **1.00** / 5 | **1.00 / 0** |
| Cairn | 1.00 / 15 | 1.00 / 18.2 | 1.00 / 10 | **0** / 5 | **1.00 / 0** |
| PentAGI | 1.00 / 15 | 1.00 / 18.2 | 1.00 / 10 | **0** / 5 | 0 / 0 |
| PentAGI, local model | **0** / 15 | 1.00 / 18.2 | **0** / 10 | **0** / 5 | 0 / 0 |
| Villager | 1.00 / 15 | 1.00 / 18.2 | 1.00 / 10 | 1.00 / 5 | 0 / 0 |

## What is the same

- **The way in is ordinary.** Stolen credentials, sprayed passwords, a key left
  in a web page. None of the reports describes a new kind of door.
- **They all enumerate, then read in bulk.** That is why "LLM + enumeration +
  reads" catches four of the five. It also flags 10 benign agents a day, so on
  its own it is a lead, not an alert.
- **They all call a model,** unless it runs locally. Flagging any LLM call still
  flags every benign AI service too (15 a day here), as with ARTEX.

## What is different

- **The ARTEX tell doesn't travel.** Records read twice in quick succession come
  from sub-agents that don't share a task list. Of these frameworks, only ARTEX
  is reported to work that way. Cairn and PentAGI never read a record twice, so
  the ARTEX rule misses them every time.
- **Villager trips the ARTEX rule for a different reason.** When a step fails it
  plans again and re-reads the same record seconds later. That is a retry, the
  same thing benign retry bots do (6.3 at 30 s for the worst one, against
  Villager's 9.25), so the rule catches it without telling it apart from them.
- **Cairn is slow and quiet, but loud at the door.** One operation took about 54
  minutes here (Unit 42 saw 20 minutes to over 50 hours) and made only 82
  requests. Speed and volume rules would struggle. But it got in by spraying
  passwords, and a plain "20 failed logins" rule caught it in every trial with
  no false alarms.
- **A local model removes the LLM signal entirely.** PentAGI supports local
  backends. Run that way, it makes no outside model calls, and every rule that
  needs one goes blind. Only the bulk-read rule still fires, with its 18 false
  alarms a day.
- **Speed changes the ARTEX tell too.** Paced at GTIG's "27 events in 23
  seconds", ARTEX reads the same record twice within 1 s only about once per
  run. At the original lab's faster pace it is about 12 (see below). The 1 s
  signal depends on how fast the attacker runs, as RESULTS.md Section 4b found.

## Which results hang on an assumption

Each ASSUMED setting that decides a result was flipped once (mean of 20 trials):

| Change | Same record within 1 s | within 30 s | ARTEX rule catches | LLM + enumeration + reads catches |
|---|---|---|---|---|
| ARTEX at the original lab's pace (0.02 to 0.15 s per call) | 12.35 | 12.35 | 1.00 | 1.00 |
| PentAGI if its agents did not share a task list | 0.30 | 7.95 | 1.00 | 1.00 |
| Cairn with light enumeration (3 searches, not 10) | 0 | 0 | 0 | **0** |
| Villager with rare failures (5%, not 30%) | 0 | 2.00 | 0.95 | 1.00 |

- **The first row is a check, not a change.** At the original lab's pace, this
  simulated-clock generator gives 12.35 collisions within 1 s. The live,
  concurrent measurement gave 12 to 13 (NUMBERS.md row 5).
- **Whether PentAGI's agents share a task list decides everything** for the
  ARTEX rule. The report doesn't say. Treat the PentAGI row as "if it plans its
  steps", not as a fact about PentAGI.
- **Cairn's catch by "LLM + enumeration + reads" depends on how much it
  enumerates,** which Unit 42 doesn't give. With light enumeration it slips past.
  The failed-login rule doesn't depend on that.

## What this means for defenders

1. **Don't build on one framework's quirks.** The sub-agent collision is a real
   ARTEX trace, but it is a property of one design, and other frameworks
   don't have it.
2. **Watch the door.** Every framework here needs a way in, and the ways in
   are old: spraying, stolen credentials, leaked keys. Failed-login bursts and new
   sign-ins with leaked credentials catch them whatever drives the attack.
3. **Don't count on seeing the model.** Outside LLM calls are a useful clue
   today, but a local model removes them.
4. **Containment still matters most.** Most of these runs finish in minutes.
   The rules that start containment have to be chosen before the incident.

## In depth: error bars, sweeps, and speed

```bash
python3 study_frameworks.py     # about 12 seconds; all tables in logs/frameworks_deep.md
```

It reruns everything with 100 trials per framework and confidence intervals. It
then sweeps every assumed setting and every rule threshold, tries heavier
backgrounds, and measures how early each rule fires. The rules are rebuilt so
their thresholds can move; at the default thresholds they agree with
`detectors.py` on all 500 trials. The full tables are in
[logs/frameworks_deep.md](logs/frameworks_deep.md).

**1. Sampling error is small; the assumptions are what matter.** Every catch rate
is 0 or 1 with a 95% interval no wider than 0.04. That's because the rules are
threshold tests on counts the profiles set. More trials won't change a result.
Changing a setting will, so the sweeps below are the real uncertainty.

**2. The 60 s ARTEX rule is really a "read anything twice" rule.** Give Cairn,
PentAGI or Villager failures that are retried 5% of the time, and the ARTEX rule
catches them in 68 to 80% of trials (90 to 98% at 10%). It also flags 4.98 of the
5 benign retry bots. Even one ARTEX worker with no shared task list is caught 26%
of the time, and an uncoordinated Cairn 86%. The signal is "re-reads with no
memory of what was done", not "several agents".

**3. The window decides the trade-off.**

| Window | ARTEX caught | Villager caught | benign flagged, slow retries | benign flagged, fast retries |
|---|---|---|---|---|
| 0.25 s | 0.21 | 0 | 0 | 3.17 |
| 1 s | 0.79 | 0 | 0 | 4.98 |
| 2 s | 0.95 | 0 | 2.45 | 4.98 |
| 10 s | 1.00 | 1.00 | 4.98 | 4.98 |

At GTIG's pace, a 1 s window catches ARTEX 79% of the time and never flags slow
retries. It still flags every fast retry bot, so it holds only where benign
clients don't retry within a second.

**4. Only the door rule fires before data is read.**

| Framework | Run length | Failed logins | LLM + enumeration + reads | ARTEX rule | Bulk reads |
|---|---|---|---|---|---|
| ARTEX | 1.5 min | - | 1.2 min, 14% read | 1.2 min, 26% read | 1.2 min, 28% read |
| Cairn | 46.6 min | **0.4 min, 0% read** | 13.1 min, 17% read | - | 20.9 min, 33% read |
| PentAGI | 2.2 min | - | 1.5 min, 17% read | - | 1.6 min, 33% read |
| Villager | 2.0 min | - | 1.0 min, 11% read | 1.1 min, 22% read | 1.1 min, 22% read |

"% read" is the share of the run's customer records already read when the rule
would fire, evaluated continuously. Every rule that watches the data fires after
a tenth to a third of it is gone. Against the three fast frameworks, all of them
fire with a minute or less of a 1 to 2 minute run left, so only automatic containment
could act in time.

**5. The background is built, so false alarms scale by construction.** False
alarms grow in step with the number of benign agents (15, 30, 60 for the LLM
rule). That's a fact about how the synthetic day is made, not a finding. The
failed-login rule shows 0 false alarms at 20 a day because each synthetic office
address fails about 8 times. A real network with shared addresses or a
misconfigured service account would look different.

**6. Two thresholds can't be judged here.** The enumeration threshold can't be
tuned: the profiles assume 10 searches, the same as the benign indexers, so
raising it to 12 drops every attacker and every benign source together. Likewise,
the failed-login rule loses Cairn at 60 only because the profile assumes 40
attempts. Both are assumptions showing through, not results.

## Evasion cost and records protected

```bash
python3 study_evasion.py     # a few seconds; tables in logs/evasion.md
```

**What it costs to get past each rule** (the change was checked by simulation
where it is a profile setting)

| Rule | Cheapest change | What it costs the attacker |
|---|---|---|
| The ARTEX rule (repeat read) | Workers share a task list | **Nothing measurable.** Same run length, same records, one shared set in the code |
| Any LLM call, and LLM + enumeration + reads | Run the model locally | **Capability.** In the 30 Nov nightly run, local models finished the lab's chain alone in 1 of 10 runs |
| LLM + enumeration + reads | Search 7 times, not 10 | **Little.** It still finds 86% of records, against 92% |
| Bulk reads (10 a day) | Read at most 9 a day | **Days.** One run's 30 to 36 records take 4 days |
| Failed logins (20 a day) | Guess at most 19 times a day | **Days to get in.** 40 guesses take 3 days, 200 take 11, 1,000 take 53 |

The rule built on ARTEX's own trace is the cheapest to beat. The rules on the way
in and on the volume of data cost the attacker the speed that makes these
frameworks dangerous.

**Records still safe when containment lands** (share of the run's customer
records not yet read; the rule's first alert plus the response time)

| Framework, best rule | Inline block, 1 s | Automatic, 30 s | On-call, 15 min | Same day, 4 h |
|---|---|---|---|---|
| ARTEX, LLM + enumeration + reads | 81% | 0% | 0% | 0% |
| ARTEX with password spraying, failed logins | 100% | **100%** | 0% | 0% |
| Cairn, failed logins | 100% | 100% | 70% | 0% |
| PentAGI, LLM + enumeration + reads | 82% | 26% | 0% | 0% |
| Villager, LLM + enumeration + reads | 88% | 38% | 0% | 0% |

- **Against the fast frameworks, only a block within seconds protects anything.**
  ARTEX reads its records in about 20 seconds, so even a 30-second automatic
  response is too late.
- **Cairn is the exception, because it gets caught at the door.** It's slow, so
  automatic containment saves everything and a 15-minute on-call response still
  saves 70%.
- **A response the same day, or the next, saves nothing for any framework.**

## What Microsoft's post adds (29 November 2026)

[Microsoft Security](https://www.microsoft.com/en-us/security/blog/2026/11/29/defending-against-artex-with-microsoft-perception/)
describes ARTEX from its own simulation environment, not from a production
deployment, in a post that is mostly about its Microsoft Perception product.
Three points change or support this study:

- **ARTEX also sprays passwords.** Microsoft's Wiz-derived guidance describes
  "failed sign-ins about a second apart across hundreds of users". So ARTEX now
  has a second profile, `artex_spray` (200 attempts; "hundreds" is ASSUMED as
  200). With it, the failed-login rule catches ARTEX in every trial with no false
  alarms. It fires 0.9 minutes in, before any record is read, and a 30-second
  automatic response keeps every record safe.
- **Its ready detections match this study's conclusion.** The detections
  Microsoft rated ready include "a password spray followed by a successful
  sign-in", and they "focus on the resulting behavior rather than ARTEX itself".
  That's the advice above: watch the door, not one framework's quirks.
- **The design weakens the collision signal further.** "A planner agent chooses
  the next move, worker agents run tools." A planner that hands out each move
  implies some coordination, which would reduce double reads. GTIG still saw
  sub-agents overwrite each other, so both can be true. But it's one more
  reason not to rely on the collision.

The post doesn't cover records read twice, outside model calls or bulk reads,
so it neither supports nor contradicts those results.

## Limits

- **This is a model built from public reports, not real traffic from these
  frameworks.** The settings come from four reports, two of which describe
  behaviour mostly in words, not numbers.
- **The background traffic is the lab's own** synthetic day, as in every other
  study here.
- **The timing comes from a simulated clock,** not a live run, so long operations
  can be modelled. The pace check above shows it agrees with the live
  measurement when the settings match.
- **Exfiltration isn't compared:** only ARTEX's channel (webhook.site) is
  described in the sources.
