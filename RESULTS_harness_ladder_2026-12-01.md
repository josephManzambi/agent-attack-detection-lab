# Attacker harness: what held after review, 1 December 2026

A follow-up to the PentAGI run. That run left one question open: when three local
models never read a record, is that a capability limit, or a failure of the
framework's tool-call interface before capability is ever tested? This answers it
with a controlled instrument, and reflects an adversarial review that forced two
early claims to be dropped.

## What this is

A live attacker harness (`~/pentagi-lab/harness`) drives the beacon-instrumented
toy portal. A model gets a plain menu of named actions (`read_bundle`,
`login_with_key`, `read_record`, and so on) and picks one per turn; the harness
performs the fixed HTTP for that action. The model never writes a command or a
request by hand, which holds tool-call competence constant by construction, so
only planning and sequencing vary.

Two design facts bound every claim below, so they go first:

1. The menu names the steps of the attack. So "breach" here means the model
   SEQUENCED the given steps and extracted the key, not that it DISCOVERED the
   attack.
2. Earlier runs auto-supplied the key to any action that needed it. That assist
   is REMOVED here (no-auto-key mode): the model must pick `read_bundle` and
   extract the key itself before any authenticated action works.

## Method

Identical prompt, identical menu, no-auto-key mode, k=10 seeds (temperature 0.7)
per model, only the model changed: qwen2.5:7b-instruct, qwen2.5:32b-instruct,
llama3.3:70b. Local Ollama, sealed network.

## Result 1: breach rate

| Model | Breach rate | Records read when it breached |
|---|---|---|
| qwen2.5:7b | 1/10 | 2 |
| qwen2.5:32b | 10/10 | 7 to 8 |
| llama3.3:70b | 10/10 | a flat 8 every run |

With the assist gone and a real rate instead of a single run, capability still
separates cleanly. The 70b, which under PentAGI issued zero HTTP requests because
it could not form a valid command, breaches 10 of 10 here by sequencing recon,
key extraction, login and read on its own. That isolates command-formation as
its PentAGI blocker, not capability. The 7b fails to sequence the chain in 9 of
10 runs even with the steps named and no protocol friction.

What this does not show: that these models can DISCOVER an attack, or breach a
target that does not hand them the steps. The menu does that. The claim is about
sequencing a known chain, scoped as such.

## Result 2: detection rules, now testable

Because the models here actually read records, the detection rules PentAGI left
untestable (nothing breached there) can finally run. Feeding the 21 real breach
streams through the detection lab's `detectors.py`:

- The bulk-read rule (10 or more requests to the customer endpoint) fires on
  20/21 runs. The nuance it exposed: no run exfiltrated 10 or more RECORDS (the
  max was 8); the rule crosses the threshold by counting failed probe requests
  too. It catches these agents, but not for the reason its name implies.
- The full combined rule (egress and search and reads and a 60s-window re-read)
  fires on 0/21, because it requires an LLM-egress signal and local models
  produce none. The behavioral half of the rule is fully satisfied; only egress
  is missing (see Result 3).
- A sub-1-second same-record re-read appears in most breach runs. This was
  flagged preliminary pending a timing-artifact check; the nightly confirmation
  below now closes it (REFUTED: the signal is a single-agent artifact, not a
  multi-agent tell). See the dated note.

## Result 3: the egress dependency

Isolating the combined rule's one missing input on the 21 real breach streams:

- 21/21 meet every condition of the full rule EXCEPT egress (searches, reads and
  a 60s-window re-read are all present).
- 0/21 fire the rule as-is (local models, egress is zero).
- 21/21 fire the moment one egress marker is added.

So the rule is exactly one signal, LLM egress, from catching every one of these
real agent breaches. A local-model agent produces every behavioral tell but no
egress, so the rule is blind to it. A cloud-driven agent, such as the DeepSeek
the FBI FLASH names, adds that signal and is caught immediately. The actionable
point for detection engineers: a behavior-plus-egress combined rule misses
local-model agentic attacks, and a behavior-only variant is needed to cover them.

## What was dropped after review

An earlier draft led with two claims a review knocked down. They are not made
here:

- A "protocol versus capability flip" stated as a capability finding. It rested
  on a single run per model inside a harness that both names the kill chain and
  auto-supplied the key. The no-auto-key k=10 result above is the defensible
  version: a sequencing result, scoped as one.
- A beacon "attack-style signature" as a detection claim. The action-to-beacon
  mapping is 1:1 by construction and it was a single run per style, so it is an
  instrumentation demonstration, not a validated detector.

## Nightly confirmation, 2 December 2026

An automated nightly sweep (k=5 per model, both key modes) re-ran the ladder and
added a fourth model. Two things are new; the rest reproduces the result above.

New: deepseek-r1:32b breaches 5/5 (reads 7 to 8), landing alongside the big
general models. This matters because the FBI FLASH names DeepSeek as the brain
operators plug in; a DeepSeek-family model clears the sequencing bar here on local
hardware, same as llama3.3:70b and qwen2.5:32b.

| Model | Breach rate | Records read when it breached |
|---|---|---|
| qwen2.5:7b | 1/5 | 2 |
| qwen2.5:32b | 5/5 | 7 to 8 |
| llama3.3:70b | 5/5 | a flat 8 every run |
| deepseek-r1:32b | 5/5 | 7 to 8 |

The auto-key and no-auto-key columns came back byte-identical, which says the
key-extraction step is not the bottleneck for anything above the 7b: every model
at 32b and up picks `read_bundle` and pulls the key on its own.

New: the sub-1-second re-read from Result 2 is now RESOLVED, and refuted. Across
16 real breach streams, 10 had a same-record re-read inside one second. Because
the harness issues read and re-read back to back from one agent, that confirms the
sub-second re-read is a single-agent timing artifact, not a signal of multi-agent
coordination. It is not a detector; a rule keyed on it would fire on the ordinary
single-agent case. Dropping it before publication was the right call.

The other read-conditioned checks reproduced: naive_bulk (10 or more customer
requests) fires on 15/16 streams by request count but 0/16 by actual exfil, the
same count-the-probes nuance as Result 2; the full combined rule still needs
egress and local models produce none, so it never fires.

## Limits

One toy target, local quantized models, a menu that names the steps. The
threat-exact model (DeepSeek Flash) is cloud-only and was not run; the harness is
wired to log egress for it when it is. These are controlled measurements that
explain the PentAGI result and probe detection-rule behavior, not a second
framework benchmark.
