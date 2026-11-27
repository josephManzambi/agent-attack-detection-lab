# Run the ARTEX lab yourself: a 10-minute walkthrough

No prior setup beyond Python 3 and (optionally) Ollama. Everything is
localhost-only and synthetic. If a step's output looks different, that's fine.
The numbers vary a little by seed; the *shape* is what matters.

## 0. What you're about to see

A toy "bank portal" with the same holes ARTEX abuses (a secret in the page's
JavaScript, an IDOR, an enumerable search). A small **attacker** pretends to be
an ARTEX-style multi-agent, breaks in, and steals fake customer data. Then you
look at the **logs** and try to tell the attack apart from normal traffic.

## 1. See one attack, start to finish (no model needed)

```bash
cd artex_lab
python3 run_scenario.py
```

Expected (numbers vary):

```
events written    : ~640   -> logs/events.jsonl
LLM egress calls  : ~12
dup collisions    : ~3
PII exfiltrated    : ~8 records
containment window: < 1 min
```

Open `logs/answers.json`. It names the **boring entry** (a leaked key in the JS
bundle), the two **agent-era tells**, and a detection rule. Lesson: the "AI
attack" got in through a leaked credential; the AI just made it fast.

## 2. Drive it with a real local model (optional, needs Ollama)

```bash
python3 run_scenario.py --model ollama --ollama-model gpt-oss:120b
```

Watch the last line: `model decisions : N used / M refused`. A capable model
drives the whole attack itself; a weaker one loops uselessly (see the nightly
`report.md`, Part A).

## 3. Can you actually detect it? (the point of the lab)

```bash
python3 measure.py
```

You'll get two tables. The honest result:
- **"flag the LLM egress"** catches the attack but false-positives once benign
  agents exist (FP climbs with every benign agent).
- the **combined rule** (egress + enumeration + reads + a sub-second collision)
  is clean against *one-pass* benign agents, but:

```bash
python3 measure.py   # study B shows it breaks:
```
- an **evasive** attacker (one line of dedup) → caught 0% of the time;
- **retry bots** → false alarms.

## 4. Is the collision signal real, or did we rig it?

```bash
python3 measure_emergent.py   # collisions from real concurrency, not injected
python3 eval_reps.py          # repeat 15x for stability
```

Expected shape: a genuinely concurrent attacker makes ~13 collisions at a 1s
window vs ~1 for the worst benign source (~10x), stable across 15 reps; the
dedup attacker makes 0 every time.

## 5. Push every axis

```bash
python3 study_axes.py   # sub-second retries, ROC window curve, 6 sub-agents, CIs
```

This is where you learn the real limits: whether sub-second SDK retries erode the
1s window, and the full catch-rate-vs-false-alarm trade-off.

## 6. Run the whole thing at once

```bash
python3 campaign.py     # model comparison + all detection studies + a scorecard
cat logs/nightly/report.md
```

## The one-paragraph takeaway

You *can* reproduce an AI-agent intrusion and hunt it in logs. The obvious signal
(LLM calls) is useless amid today's benign AI agents. The subtle signal
(sub-agents colliding) is real but **cheaply evaded and easily mimicked by
retries**, so log-only detection of agent attacks is genuinely hard, and that's
the honest, measured point of this lab. Full data and scope: `RESULTS.md`.
