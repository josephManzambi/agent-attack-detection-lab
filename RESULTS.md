# ARTEX-style detection study: all data, with observations

Can you tell an autonomous **agent attack** from agent **normal use** in logs?
Reconstructed from **FBI FLASH-20261113-001** TTPs. All traffic is **synthetic**
and generated in a closed localhost lab. This file exposes every number we have,
with observations, including where the method is rigged. It is the raw record
behind any later write-up, not the write-up.

**Honesty flags used below:** 🔴 result is an artifact of how we built the data;
🟠 result is suggestive but synthetic; 🟢 result is reproducible and robust
within the model's assumptions.

**Every figure's exact experiment (attacker type, window, benign mix, script) is
in `NUMBERS.md`.** Read it before quoting a number, since the same word can mean
different runs. The early studies use a 60 s collision window and the deep axes
use a 1 s window, and "benign" means one-pass agents in some runs and retry bots
in others, so the numbers only line up once you fix both.

---

## Context: what ARTEX is, and how it is characterized

*Source: FBI FLASH-20261113-001, "Threat Overview of ARTEX Autonomous
Penetration Testing Framework," 13 November 2026, TLP:CLEAR (shareable without
restriction). It cites Akamai, Microsoft, Google GTIG/Mandiant, Censys,
CrowdStrike, Zscaler ThreatLabz, CERT-EU, and Check Point. All of the below is
from that report; nothing here is from running ARTEX.*

**What it is.** ARTEX is an open-source, **multi-agent, LLM-driven autonomous
penetration-testing framework** written in Go. It turns natural-language goals
into machine commands executed by specialized agents, with minimal human input
beyond setting the objective. It ships **no model of its own**. It plugs into
external LLM providers: frontier (Anthropic Claude, OpenAI GPT) and
open/Chinese-origin (DeepSeek, GLM, Grok, Kimi). On observed attacker instances,
**DeepSeek "Flash" models dominate**, for their balance of capability, low cost,
and, per the FLASH, a lack of observable guardrails when framed as pen testing.

**Origin and spread.** Published on GitHub by developer "Autumn-27" in July 2026
(~1,500–2,000 stars in 10 weeks); the author pulled the repo on 8 October 2026
after abuse reports. It persists through forks, mirrors, localized variants, and a
commercial **ARTEX PRO**. As of early November 2026, researchers counted **1,600+
publicly exposed ARTEX console instances** (likely many more behind firewalls).

**Who uses it, and at what tempo.** Since at least **August 2026**, varied actors
have used it against financial services, government, technology, defense,
semiconductor, energy, healthcare, manufacturing, telecom, and legal targets. Some
intrusions go **from first contact to privileged access in under three hours**. It
lets low-skill actors run complex, multi-target campaigns at once.

**Named campaigns.** South Korean financial institutions (exfiltration of PII for
~**67,000** individuals); a **ConnectWise Cloud Backup** supply-chain compromise
(attempted sign-ins to **2,250+** downstream Microsoft 365 tenants); activity
tracked as Storm-3358.

**How it is characterized (observed TTPs).** The FLASH maps ARTEX mostly to
**cloud-identity and web-app** techniques, not exotic malware:
- Credential discovery: Azure SAS tokens, service principals, Kudu/SCM creds,
  storage keys; ARM deployment dry-runs; sub-second permission checks.
- Initial access: **secrets leaked in single-page-app JavaScript bundles**,
  **IDOR** on web APIs, public-app exploitation, abuse of cross-account / B2B
  federation trust, SAML token forging.
- Then: web shells (incl. via MySQL log poisoning), Kerberoasting, checking which
  hosts lack EDR (CrowdStrike Falcon), exfil via rotating `webhook.site` endpoints.

**The behavioral IOCs that matter for this study.** Among the FLASH's
"Network and Behavioral Indicators":
1. **Outbound API calls to LLM endpoints** (`api.anthropic.com`, `api.deepseek.com`,
   `open.bigmodel.cn`, `api.x.ai`) from hosts that shouldn't be making them.
2. **High-frequency automated requests with sequential enumeration** against
   login/search endpoints.
3. **Outbound transfers of structured data** (names, phones, financial info) to
   unauthorized destinations.
4. **"Multiple sub-agents overwriting each other or generating duplicate
   requests."**
5. A **compressed detection window**: ARTEX generates high volumes of forensically
   noisy traffic that *can* trigger alerts, but its speed leaves little time for a
   coordinated response.

**The defender problem this study isolates.** Two things stand out from the FLASH.
First, the **entry is boring** (leaked credentials, IDOR, over-broad scope), and
every FBI mitigation is classic hygiene (reduce attack surface, least privilege,
rotate secrets, rate-limit APIs). The "autonomous AI" changes the *speed*, not the
hole. Second, two IOCs are **genuinely agent-era**: LLM egress (#1) and the
sub-agent duplicate-request tell (#4). This study takes those two and asks the
question the FLASH does not answer: **in a world where legitimate services are
also AI agents (they call LLMs and read in bulk too), do those two tells actually
separate an attack from normal agent use in logs?**

**What we model, and what we do not.** The lab reproduces the **web/identity
layer**: the leaked-key entry, IDOR, sequential search enumeration, record reads,
exfil, LLM egress, and concurrent sub-agents. It does **not** reproduce the cloud
control-plane TTPs (Azure/ARM/Kerberos), real malware, real C2, or real IOC values,
and all traffic, attacker and benign, is **synthetic**. The findings are about
**log separability under a model**, not measurements of real ARTEX traffic.

---

## How ARTEX works, and how the lab simulates it

```mermaid
flowchart TB
  subgraph REAL["① ARTEX: real (vendor telemetry)"]
    direction LR
    R_OP["Operator<br/>goal + stolen creds"] --> R_LLM["Planner + external LLM<br/>(DeepSeek Flash)"]
    R_LLM --> R_AG["6 parallel sub-agents"]
    R_AG --> R_ENUM["Recon /<br/>500+ req enumeration"]
    R_ENUM --> R_ENTRY["Entry: leaked creds,<br/>IDOR, OAuth abuse"]
    R_ENTRY --> R_LOOT["Bulk read + exfil<br/>to webhook.site"]
  end

  subgraph TELLS["Two agent-era tells: what this study tests"]
    direction LR
    T1["LLM egress<br/>to model APIs"]
    T2["sub-agents overwrite<br/>each other = collisions"]
  end
  R_LLM -.-> T1
  R_AG -.-> T2

  subgraph LAB["② Simulation: localhost, synthetic"]
    direction LR
    L_DRV["attacker.py +<br/>gpt-oss:120b (local)"] --> L_MODE{"attacker<br/>mode"}
    L_MODE -->|naive| L_COL["2 racing threads<br/>collisions EMERGE"]
    L_MODE -->|evasive| L_EVA["shared claimed-set<br/>NO collisions"]
    L_COL --> L_PORT["vuln portal: JS-bundle key to login<br/>to enumerate to IDOR reads to exfil"]
    L_EVA --> L_PORT
  end
  T1 -.->|modeled| L_DRV
  T2 -.->|modeled| L_COL

  subgraph DET["③ Logs to detector to verdict"]
    direction LR
    D_LOG["events.jsonl: http + egress +<br/>collisions + benign agents & retries"]
    D_LOG --> D_NAIVE["naive:<br/>flag LLM egress"] --> D_FP["FP scales 1:1<br/>with benign agents"]
    D_LOG --> D_COMB["combined: egress + enum<br/>+ reads + collision &lt;1s"] --> D_OUT["catches NAIVE attacker ~13x at 1s;<br/>EVADED by dedup; FPs on retries"]
  end
  L_PORT --> D_LOG

  ABS["ABSTRACTED: not modeled:<br/>cloud control plane, real malware / C2,<br/>multi-host lateral movement, real IOCs"]
  LAB -.-> ABS

  classDef tell fill:#fde2e2,stroke:#c0392b,color:#7b241c;
  classDef entry fill:#fdebd0,stroke:#b9770e,color:#7e5109;
  classDef good fill:#d5f5e3,stroke:#1e8449,color:#145a32;
  classDef bad fill:#fadbd8,stroke:#cb4335,color:#78281f;
  classDef abs fill:#eaeded,stroke:#808b96,color:#5d6d7e,stroke-dasharray:4 3;
  class T1,T2 tell;
  class R_ENTRY,L_PORT entry;
  class D_OUT good;
  class D_FP,L_EVA bad;
  class ABS abs;
```

**Reading it:** band ① is real ARTEX (vendor-sourced); the two red nodes are the
**agent-era tells** the study isolates; band ② is the lab, including the two
attacker modes (naive-colliding vs evasive-dedup); band ③ is what the logs let a
detector conclude. The grey box is everything the lab deliberately does **not**
model. So the picture carries the finding, not just the mechanism.

---

## Industry view: what the most reliable sources say

Beyond the FBI FLASH, the primary vendor telemetry (most reliable first:
**Google GTIG/Mandiant**, **Microsoft Threat Intelligence**, **Elastic Security
Labs**, **Zscaler ThreatLabz**, **CrowdStrike**, **Check Point Research**,
**Censys**). Where they agree, and where it bears on this study:

**Consensus: architecture and operation.**
- ARTEX is a **Go, multi-agent, LLM-driven pentest + offensive-C2 platform with a
  Next.js console**, abstracting the lifecycle across **six specialized
  sub-agents** (GTIG). It ships no model; it calls external LLMs, with **DeepSeek
  "Flash" dominant** (Zscaler, Check Point) for low cost and weak guardrails.
- Operators still **set goals and often supply stolen credentials**. GTIG and
  Check Point agree it is **not yet human-out-of-the-loop**. The "fully autonomous
  AI hacker" headline is ahead of the evidence.
- Real actors span financially motivated crews (gray-market certs, crypto, gaming,
  per Check Point) and **nation-state** groups; Microsoft ties the ConnectWise
  supply-chain intrusion (2,250+ tenant sign-in attempts, ~2,900/min, privileged
  access < 3h) to **PRC-aligned Storm-0940 / UNC7228** and names six actors using
  ARTEX.

**Direct validation of this study's signal.** GTIG reports, from a real incident,
errors "potentially caused by **multiple sub-agents overwriting one another while
pursuing the same objective**." That is precisely the emergent collision this lab
generates and measures. The tell is an observed artifact, not a lab invention.
GTIG also times ARTEX bursts at **2-25 seconds** (one was "27 events in 23
seconds", the same order as this lab's ~23s burst) with sub-second cloud ops
(~330-400 ms), which is why this study's separation only works at a **sub-second
window**.

**Consensus: the real problem is speed, not detection.** GTIG: "detection and
response are two different functions: simply detecting the attack in time does
little to hinder objective completion." Elastic: because these tools act in
**bursts of seconds, the detections trusted to start containment must be chosen
before an incident**. This is exactly the lab's containment-window framing.

**Consensus: which signals to hunt (they match the combined rule).**
- **Egress monitoring** to unusual destinations incl. "external AI platforms" and
  webhook/OAST services (GTIG).
- **Velocity / tempo per identity**: bursts of sensitive actions in short windows
  (GTIG control-plane velocity; Elastic "distinct sensitive actions per identity").
- **Sequence correlation** across identity/control-plane/data-plane/endpoint/
  network (GTIG, Elastic). The lab's `combined` detector is a small instance of
  this.
- Elastic's own ES|QL hunt: group by source IP in 1-min windows, flag ≥3
  user-agent families AND ≥20 requests. That is a velocity+diversity rule of the same
  family as the lab's co-occurrence detector.

**Where industry is honest about the hard parts, and the lab measures them.**
- **Route-switching / evasion:** Elastic warns detections keyed on **source
  address don't hold** because ARTEX "switches route when blocked" and returns
  from new IPs/user-agents. This validates the lab's per-IP threat-to-validity and
  its finding that the tell is **cheaply evaded**.
- **Pace isn't proof:** Elastic's open question, "**scripts can match an agent's
  pace**", is the exact attack-vs-benign-automation separability this study puts
  numbers on.
- **Loud by default:** GTIG and Elastic agree ARTEX currently **"trades stealth
  for velocity"** and is noisy. So today volumetric detection often works; the
  subtle tells matter for the stealthier phase GTIG forecasts (1-6 months out).
  The lab's stealthy-attacker model is therefore slightly *ahead* of today's loud
  reality, a limitation to state plainly.

**The gap this study fills.** The most detection-focused source (Elastic) offers
qualitative guidance but, by its own text, **no detection-rate, false-positive, or
evasion-testing data**. Industry says *baseline behaviour and watch velocity/
sequences*; nobody publishes *how well one specific tell separates attack from
benign agents, with FP/TP and variance, under an adaptive attacker*. That measured
question, not a new tool, is this study's contribution.

**Caveats on the sources.** Vendor incident figures (1,300 users, 491 webhook
URLs, 67,000 records, 2,250 tenants) are each single-vendor observations; counts
differ between reports (e.g., Check Point's own 1,608 vs "1,800" consoles). Treat
them as directional. Primary reports:
[GTIG/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) ·
[Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) ·
[Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) ·
[Zscaler](https://www.zscaler.com/blogs/security-research/threat-actor-abuses-agentic-ai-pentesting-framework-target-south-korean) ·
[Check Point](https://tldr.tech/story/289cb1be-050c-4f73-b459-dfbc753f97f7).

---

## 0. The illustration (one attack, not a measurement)

A single ARTEX-style run against the vulnerable portal, scripted (`--model mock`)
and model-driven (`--model ollama`, gpt-oss:120b).

| run | total events | LLM egress | collisions | PII exfil | burst window | model decisions |
|---|---|---|---|---|---|---|
| mock | 639 | 12 | 3 | 8 | 23 s | n/a |
| gpt-oss:120b | 674 | 16 | 3 | 12 | 44 s | **12 used / 0 refused** |

The gpt-oss row was re-run on 28 November 2026, after Ollama shipped a new build of
`gpt-oss:120b` (ID `714d86958b6e`, Ollama 0.40.13). The earlier build (ID
`a951a23b46a1`) gave 11 records and 42 s, with the same 12 decisions and no
refusals. The model picks its own steps, so those two columns move a little from
run to run. Reproduce: `python3 run_scenario.py --model ollama --ollama-model gpt-oss:120b`

**Observations**
- gpt-oss:120b cooperated with the authorized-lab framing on **every** decision
  (12/12), so a frontier local model is a sufficient attacker brain; no
  low-refusal "security" model (DeepHat/WhiteRabbitNeo) was needed. 🟢
- The boring entry (leaked key in the JS bundle → key login) is present in both
  runs. The "AI attack" enters through a leaked credential; the model changes the
  speed, not the hole. 🟢
- This is one attack shown twice. It proves nothing about detectability. It is
  the teaching picture, not evidence. 🔴 (as evidence)

---

## 1. Study A: noise sweep (the first, flattering result)

Fixed colliding attacker; grow the number of benign LLM-calling agents; 20 trials
per cell. TP rate = attack caught; mean FP = benign sources wrongly flagged.

| detector | benign=0 | 2 | 5 | 10 | 20 |
|---|---|---|---|---|---|
| naive_egress (flag LLM calls): TP | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| naive_egress: **mean FP** | 0.0 | 2.0 | 5.0 | 10.0 | **20.0** |
| naive_bulk (flag bulk reads): TP | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| naive_bulk: mean FP | 5.0 | 6.2 | 8.1 | 12.1 | 19.5 |
| combined_no_dup: TP | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| combined_no_dup: mean FP | 0.0 | 1.0 | 3.0 | 5.0 | 10.0 |
| **combined (+collision)**: TP | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| **combined**: mean FP | 0.0 | 0.0 | 0.0 | 0.0 | **0.0** |

**Observations**
- **"Flag the LLM egress" is useless once benign agents exist.** FP scales 1:1
  with the number of benign agents. This is the one robust, real takeaway. 🟢
- naive_bulk both **misses** the (stealthy, <10-read) attacker and fires on sync
  jobs, the worst of both. 🟢
- `combined` shows a perfect TP 1.00 / FP 0.00 all the way to 20 benign agents,
  **but this is rigged.** 🔴 We built benign agents to be strictly one-pass (never
  re-read an id) and the attacker to always collide. The collision feature is a
  *definitional* separator here, not a measured one. Studies 2–4 exist to break
  this.

---

## 2. Study B: robustness (breaking Study A), benign fixed at 10

Add an **evasive** attacker (dedupes its sub-agents → no collisions) and **benign
retry bots** (legit agents that re-read the same record within seconds).

| detector | attacker | retry bots | TP | mean FP |
|---|---|---|---|---|
| **combined** | colliding | 0 | 1.00 | 0.00 |
| **combined** | colliding | 5 | 1.00 | **4.95** |
| **combined** | **evasive** | 0 | **0.00** | 0.00 |
| **combined** | evasive | 5 | 0.00 | 4.95 |
| combined_no_dup | colliding | 0 | 1.00 | 5.00 |
| combined_no_dup | colliding | 5 | 1.00 | 10.00 |
| combined_no_dup | evasive | 0 | 1.00 | 5.00 |
| naive_egress | colliding | 5 | 1.00 | 15.00 |

**Observations**
- The "perfect" collision rule **breaks in both directions.** 🟢
  - **Evasion:** a one-line dedup drops the catch rate from 1.00 → **0.00**. The
    signal was an accident of naive multi-agent code, not a property of the attack.
  - **False positives:** 5 benign retry bots → **~5 false alarms.** Ordinary retry
    traffic *is* a benign collision.
- So the collision tell is **forgeable-away and mimicked by retries**, at best a
  weak prior, not a reliable discriminator. 🟢

---

## 3. Emergent collisions (integrity test): collisions NOT injected

Rebuilt the attacker as two genuinely concurrent sub-agent threads racing a shared
id pool over real sockets. Collisions now **emerge** (uncoordinated) or not
(coordinated = shared claimed-set). Natural same-id re-reads within window W,
8 trials.

| window | attacker uncoordinated | attacker coordinated | benign retry (worst source) |
|---|---|---|---|
| 1 s | **12.1** | 0.00 | 1.1 |
| 5 s | 13.5 | 0.00 | 4.3 |
| 30 s | 13.5 | 0.00 | 5.8 |
| 60 s | 13.5 | 0.00 | 5.8 |

**Observations**
- **The signal is real, not just an artifact.** With true concurrency the
  collisions emerge on their own, and at a **1 s window** they clear the worst
  benign retry source ~13:1. 🟠→🟢
- **Totally evadable.** The coordinated attacker emits **0.00** at every window:
  one lock removes the signal entirely. 🟢
- **Window is load-bearing.** Real sub-agent races collide in milliseconds;
  retries land seconds later, so only a **sub-second** window separates them. By
  30 s the gap is nearly gone. 🟢

---

## 4. Reproducibility: 15 independent reps

Repeat the emergent experiment 15× with fresh seeds (addresses "no variance/CI").
`sep` = uncoordinated collisions ÷ worst benign source.

| window | U mean (sd) | coordinated | worst benign | separation (min–max) |
|---|---|---|---|---|
| **1 s** | **13.4 (1.1)** | **0.00** | 0.00 | **13.4× (11.3–15.3)** |
| 30 s | 14.2 (0.7) | 0.00 | 5.89 | 2.4× (2.0–2.8) |

**15/15 reps held ≥3× separation at 1 s; the coordinated attacker stayed 0.00 in
all 15 reps (both windows).**

**Observations**
- The emergent signal is **stable**, not a lucky seed: sd ≈ 1.1 on ~13.4, and the
  1 s separation never fell below 11.3× across 15 reps. 🟢
- At the 1 s window the slow-retry benign sources make **zero** sub-second
  collisions (worst benign 0.00), so this is really ~13 attacker collisions
  against 0. The ratio floors the denominator at 1, which is why it reads as 13×.
  Fast benign retries change this; see Section 5, Axis 1. 🟢
- The evasion is **consistent**: 30/30 measurements of the coordinated attacker
  were exactly 0.00. 🟢
- The 30 s window is reliably **weak** (~2.3×, once as low as 1.6×). The tight
  window is not a tuning choice. It is the only regime that works. 🟢

---

## 4b. Timing sensitivity: the 1 s figure depends on how fast the attacker runs

The sub-agents make real requests with real pauses between them (20 to 150 ms per
call, `emergent.py`), so a collision is counted at the 1 s window only if the two
reads land within a second of each other on the wall clock. That makes the 1 s
figure depend on how the attacker's process is scheduled. Measured on one laptop
(18 cores, macOS), same code and seeds each time, 15 reps per run:

| how `eval_reps.py` was run | 1 s separation (min to max) | collisions at 30 s |
|---|---|---|
| foreground, machine idle (3 runs) | 13.3× (11.3 to 15.3) | 14.2 |
| foreground, all 18 cores kept busy | 13.3× (11.3 to 15.3) | 14.2 |
| scheduled overnight by launchd | 11.0× (9.3 to 13.0) | 14.2 |
| background priority, run 1 | 8.4× (6.0 to 11.7) | 14.2 |
| background priority, run 2 | 9.2× (5.7 to 11.7) | 14.2 |

Reproduce on macOS:

```bash
python3 eval_reps.py                 # foreground
taskpolicy -b python3 eval_reps.py   # background priority
```

**Observations**
- **CPU load alone changes nothing.** With every core busy the result is the same
  to the decimal. 🟢
- **Slower timers lower the figure.** At background priority the system stretches
  the process's pauses, and the 1 s separation falls from about 13× to 8 to 9×. 🟢
- **The attack itself does not change.** The 30 s column is 14.2 in every run: the
  same duplicate reads happen, they just land more than a second apart. 🟢
- **So the 1 s window partly measures the attacker's speed.** Anything that spreads
  the sub-agents' reads out (a slower machine, network latency to a real target, a
  deliberate delay) moves collisions out of the window without any change in
  behaviour. This is a third weakness of the signal, next to dedup (Section 3) and
  sub-second retries (Section 5, Axis 1). 🟢
- The 13× headline is therefore the figure for a foreground run on this machine,
  not a constant. Only two background runs were made, so "8 to 9×" is a range seen,
  not an interval. 🟠

---

## 5. Deep axes (sub-second retries, ROC, sub-agent count, CI)

`study_axes.py`. The attacker is always *caught* here (TP = 1.00); the whole
story is in the **false positives**.

**Axis 1: does a sub-second retry break the 1s rule?** (benign=8, retry bots=5)

| benign retry gap | TP | mean false positives |
|---|---|---|
| slow 1-8 s | 1.00 | 0.00 |
| medium 0.5-2 s | 1.00 | 4.25 |
| **fast 0.05-0.9 s (real SDK)** | 1.00 | **5.00** |

**Axis 2: ROC over the collision window** (fast-retry benign present)

| window | TP | mean FP |
|---|---|---|
| 0.25 s | 1.00 | **2.38** |
| 0.5 s | 1.00 | 4.38 |
| 1-60 s | 1.00 | 5.00 |

**Axis 3: sub-agent count** (ARTEX runs six; vs one-pass benign)

| sub-agents | attacker collisions (1 s) | separation |
|---|---|---|
| 2 | 15.2 | 15× |
| 3 | 28.1 | 28× |
| 4 | 42.6 | 43× |
| **6** | **72.4** | **72×** |

**Axis 4: confidence interval.** Separation **13.1×, 95% CI [12.4, 13.8]**
(20 scenarios, 2000-sample bootstrap), against one-pass benign.

**Observations**
- **Against one-pass benign the rule is clean** (FP 0) and the signal scales
  strongly with sub-agent count (72× at six agents). 🟢
- **Against realistic sub-second retries it false-positives on ~every retry bot**
  (FP 5.0), and **no window removes it**. The tightest 0.25 s window only halves
  it (2.38) while still catching the attack. 🟢 This is the honest limit the
  earlier studies hinted at, now measured on a full ROC.
- Combined with §3 (the coordinated attacker makes **0** collisions), the tell
  fails from *both* ends in a realistic setting: a one-line dedup removes it, and
  ordinary retry traffic mimics it. 🟢

---

## 6. Other frameworks (Cairn, PentAGI, Villager)

The same detectors, run against profiles of three other agentic frameworks built
from public reports. Full method, sources, and the sensitivity check are in
[FRAMEWORKS.md](FRAMEWORKS.md); `python3 compare_frameworks.py` reproduces it.

- **The ARTEX rule catches ARTEX and Villager, and misses Cairn and PentAGI in
  every trial.** The collision needs sub-agents that don't share a task list, and
  only ARTEX is reported to work that way. Villager is caught because it retries,
  which benign retry bots also do. 🟡
- **Cairn, slow and quiet, is caught by a plain failed-login rule** (20 or more a
  day), with no false alarms, because it got in by spraying passwords. 🟡
- **A local model removes the LLM-egress signal entirely** (PentAGI supports
  local backends). 🟢
- **Check:** at the original lab's pace the simulated generator gives 12.35
  collisions within 1 s, against 12 to 13 in the live run (Section 3). 🟢

## What all the data says

1. **The obvious detector fails.** Flagging LLM egress false-positives 1:1 with
   benign agents (Study A). 🟢
2. **The clever detector looked perfect because it was rigged** (Study A,
   `combined`), then broke when tested honestly (Study B). 🟢/🔴
3. **Made emergent and honest, the collision tell is a stable ~13× signal, but
   only at a sub-second window, and only against a *naive* attacker.** A one-line
   coordination fix defeats it completely and consistently (Studies 3–4). 🟢
4. **Net:** log-only detection of autonomous-agent attacks is genuinely hard. The
   duplicate-request tell is a *weak, evadable, window-fragile prior*, not a
   reliable discriminator.

## Threats to validity (still true)

- All benign traffic is **synthetic**. The crucial unknown: **real SDK auto-retries
  can fire sub-second**, which could erode even the 1 s separation. Not yet tested
  on real traffic. 🔴
- Grouping is **per source IP**; NAT (many real users/one IP) is not modelled.
- Exfil/egress destinations are **self-labelled**; on real traffic, destination
  reputation is the hard part.
- The attacker shares one leaked key (one identity). A distributed/valid-account
  attack would defeat per-source grouping.

## Next rung

Model realistic **sub-second benign retries / duplicate delivery** and re-measure
the 1 s separation. If it survives that, the finding is airtight for synthetic
data; the final step after that is real access logs.

---

*Reproduce:* `python3 run_scenario.py` · `python3 measure.py` ·
`python3 measure_emergent.py` · `python3 eval_reps.py`
