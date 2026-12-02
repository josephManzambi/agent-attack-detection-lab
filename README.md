# Catching AI agent attacks: a lab for red, blue, and purple teams

A small, reproducible lab for practising against attacks run by autonomous AI
agents. You run the attack, hunt it in the logs, and see for yourself where
detection holds and where it breaks. Everything runs on your own machine, all of
the data is made up, and no real attack tool is run.

![Lab infrastructure: an isolated, closed loop on one machine](docs/lab-infra.png)

The lab is a closed loop on a single machine: an open-source agent framework
drives a disposable sandbox against a toy portal on a Docker network with no
route to the internet, the model runs locally, and the portal's own log is what
the detectors read. Source: [`docs/lab-infra.mmd`](docs/lab-infra.mmd).

ARTEX is the worked example, because it is the best documented agentic
offensive framework (the FBI FLASH of 13 November 2026, plus the Google/Mandiant,
Microsoft, Zscaler, Elastic, and Check Point write ups). The lab reproduces its
observable pattern so defenders can practise. It does not touch any real system.

ARTEX won't be the last framework of its kind. [FRAMEWORKS.md](FRAMEWORKS.md)
runs the same detections against three others reported in 2025 and 2026 (Cairn,
PentAGI, Villager) to separate what holds for any agent attack from what is an
ARTEX quirk. In short:
- **What holds:** the way in is ordinary, and every framework enumerates and
  reads in bulk.
- **What doesn't:** the sub-agent collision is an ARTEX trace that the other
  designs don't leave, and a framework running a local model makes no outside
  LLM calls at all.

## What ARTEX is

ARTEX is an open source tool that lets someone point an AI at a target and have it
break in mostly on its own. It is a team of AI sub agents (one scouts, one
exploits, one steals data) run by a large language model. It does not come with
its own model. It plugs into an outside one, most often DeepSeek. Since August
2026, criminal and state backed groups have used it against banks, governments,
tech, and healthcare, reaching admin access in under three hours.

## How it works

Someone sets a goal and often hands it a stolen password. The sub agents then run
the normal steps of a break in, just much faster. They find an exposed system,
use a leaked key or a broken access check to get in, read data in bulk, and send
it out.

Two things are worth remembering:

- The way in is boring. It is a secret left in a web page, a token with too much
access, a missing permission check. The AI brings speed, not a new kind of door.
- The AI leaves two new traces. While it works it calls an LLM provider over the
network, and its sub agents trip over each other and ask for the same record
twice within a second. A person does not do that.

## What each team should do

### Red team

Run the chain yourself, in a safe lab, so you know what it looks like. Point a
local model at a target you own and watch it work. The point is not the AI. It is
that the hole it walks through is ordinary. So go and find your own leaked keys,
broken access checks, and over scoped tokens, and close them first.

### Blue team

Try to catch it in your logs, and learn where that fails. Flagging "something
called an LLM" is useless now, because your own apps do that too. The cleverer
signal, the sub agents colliding, catches a lazy attacker, but one line of code
removes it and ordinary retries set it off by accident. So do not lean on
detection alone. Build fast, automatic containment, because these attacks finish
in seconds, and spotting one in time does little on its own.

### Purple team

Put the two sides in one room and run the whole chain. Red shows the attack, blue
writes the detection, and both meet on the honest result: the detection is weak
and easy to dodge. That is the value. Not a clean win, but a shared and realistic
picture of what you can and cannot see, so you spend your effort on the things
that actually help, which are basic hygiene and containment.

## Run it

Needs Python 3, and optionally Ollama for the model driven attacker. No install
beyond the standard library.

```bash
python3 run_scenario.py        # one attack, start to finish, writes logs/
python3 measure.py             # naive vs combined detectors as benign agents grow
python3 measure_emergent.py    # collisions from real concurrency, not injected
python3 eval_reps.py           # repeat 15 times for variance
python3 study_axes.py          # sub second retries, ROC window curve, sub agent count, CI
python3 campaign.py            # run everything and write a report
python3 compare_frameworks.py  # the same detections against other frameworks
python3 study_frameworks.py    # the same, with error bars, sweeps, and time to detect
python3 study_evasion.py       # what it costs to beat each rule, and records protected
```

A full walkthrough with expected output is in [GUIDE.md](GUIDE.md).

## What is here

| file | what it is |
|---|---|
| `portal.py` | a deliberately vulnerable toy portal (the target) |
| `attacker.py` | the attacker simulant, with a local model driver |
| `baseline.py` | a normal day of traffic, including benign AI agents and retry bots |
| `detectors.py` | the naive and combined detection rules |
| `measure*.py`, `eval_reps.py`, `study_axes.py` | the measurement studies |
| `campaign.py` | runs the model comparison and all studies together |
| `frameworks.py`, `compare_frameworks.py`, `study_frameworks.py`, `study_evasion.py` | profiles of other frameworks from public reports, and the comparison |

## The data, honestly

- [RESULTS.md](RESULTS.md) has every experiment with observations, and marks which
results are robust, which are suggestive, and which are an artifact of how the
data was built.
- [FRAMEWORKS.md](FRAMEWORKS.md) compares ARTEX with Cairn, PentAGI, and
Villager, and marks which settings come from a report and which are assumed.
- [PREDICTIONS.md](PREDICTIONS.md) lists what the model predicts for a real
PentAGI run, written before running it.
- [NUMBERS.md](NUMBERS.md) traces every headline figure to the exact experiment
that produced it, so nothing is conflated.

## Scope and limits

This is a reproducible model, not a measurement of real ARTEX traffic. The benign
agents and the attacker are synthetic, though their shapes come from the public
reports. It covers the web and identity layer, not the cloud control plane
tradecraft, and it uses no real malware, command and control, or indicators. The
headline figure also depends on timing: the same code gives about 13 times
separation in a foreground run and 8 to 9 times at background priority, because
the collisions land further apart when the attacker runs slower (RESULTS.md,
Section 4b). The
step that would turn this from a clean model into an empirical finding is running
it against real benign traffic, such as actual retry storms and pollers.

## License

MIT, Copyright 2026 Joseph Manzambi.
