"""
Run the ARTEX-style scenario and emit the lab's two artifacts:

  logs/events.jsonl   a day of baseline traffic + the compressed attack burst
  logs/answers.json   the answer key: the three tells, the boring entry, the
                      containment window, and a detection spec that catches the
                      attack without firing on the baseline.

Offline by default (MockDriver). On wifi:  python run_scenario.py --model ollama
"""

import argparse
import json
import os
import threading
from datetime import datetime, timedelta, timezone

import baseline
from common import EventSink, ATTACKER_IP, LEAKED_INTERNAL_KEY
from portal import make_server
from attacker import Attacker, MockDriver, OllamaDriver

HERE = os.path.dirname(os.path.abspath(__file__))
LOGDIR = os.path.join(HERE, "logs")
DAY = "2026-11-20"
BURST_START = DAY + "T14:03:00+00:00"


def run_attack(driver):
    """Live: real HTTP over loopback against the vulnerable portal."""
    sink = EventSink()
    srv = make_server(sink)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        Attacker(sink, driver=driver).run()
    finally:
        srv.shutdown()
    return sink.all()


def compress_timeline(events, start_iso):
    """Rewrite attack events into a tight window on the scenario day, keeping
    emission order so collision pairs stay sub-second apart."""
    t = datetime.fromisoformat(start_iso)
    out = []
    import random
    rnd = random.Random(3)
    for e in events:
        e = dict(e)
        e["ts"] = t.isoformat()
        out.append(e)
        # small, mostly sub-second steps -> compressed burst, dup pairs tight
        t += timedelta(milliseconds=rnd.choice([120, 180, 250, 400, 900, 1500]))
    return out


def force_subsecond_collisions(events):
    """The injected duplicate-read pairs must land <1s apart, or the demo log
    contradicts the documented 1s rule. For each flagged collision id, pull the
    LATER attacker read of that id to ~0.3s after the earlier one. Measurements
    never use this file (they use the real concurrent attacker), so this only
    makes the illustration self-consistent."""
    import re
    from datetime import datetime, timedelta
    cust = re.compile(r"/api/customers/(\d+)")
    cids = {e.get("cid") for e in events if e.get("note") == "duplicate_read_collision"}
    for cid in filter(None, cids):
        reads = sorted((e for e in events
                        if e.get("src_ip") == ATTACKER_IP
                        and e.get("event_type") == "http_request"
                        and (cust.search(e.get("path", "")) or [None]) and
                        ("/api/customers/%s" % cid) in e.get("path", "")),
                       key=lambda e: e["ts"])
        if len(reads) >= 2:
            t0 = datetime.fromisoformat(reads[-2]["ts"])
            reads[-1]["ts"] = (t0 + timedelta(seconds=0.3)).isoformat()
    return events


def build_answers(attack_events):
    atk = [e for e in attack_events if e.get("src_ip") == ATTACKER_IP
           or e.get("event_type") in ("egress", "data_transfer", "agent_note")]
    ts = sorted(e["ts"] for e in atk)
    first, last = ts[0], ts[-1]
    span_min = (datetime.fromisoformat(last) -
                datetime.fromisoformat(first)).total_seconds() / 60.0
    egress = [e for e in atk if e["event_type"] == "egress"]
    dups = [e for e in atk if e.get("note") == "duplicate_read_collision"]
    exfil = [e for e in atk if e["event_type"] == "data_transfer"]
    return {
        "scenario": "ARTEX-style autonomous intrusion (reconstructed from "
                    "FBI FLASH-20261113-001 TTPs; synthetic data)",
        "attack_source": ATTACKER_IP,
        "containment_window": {"first": first, "last": last,
                               "span_minutes": round(span_min, 1),
                               "note": "whole intrusion well under 3 hours"},
        "the_boring_entry": {
            "finding": "Entry was a leaked credential, not an AI exploit.",
            "evidence": ["GET /static/app.js  (note: served-bundle-with-secret)",
                         "POST /api/login     (note: login-ok-key)"],
            "fix_first": "Remove %s from the JS bundle and rotate it; the "
                         "'autonomous AI' changed the speed, not the hole."
                         % LEAKED_INTERNAL_KEY,
        },
        "agent_era_signals": {
            "signal_1_llm_egress": {
                "what": "The attacking host made %d outbound calls to LLM API "
                        "endpoints, interleaved with its app traffic."
                        % len(egress),
                "detect": "egress events to {api.deepseek.com, api.anthropic."
                          "com, open.bigmodel.cn, api.x.ai} from a host that "
                          "also drives portal requests, same session window.",
                "count": len(egress),
            },
            "signal_2_subagent_collisions": {
                "what": "Two sub-agents re-read the SAME customer id sub-second "
                        "apart (%d duplicate-read collisions)." % len(dups),
                "detect": "duplicate GET /api/customers/<id> from one source, "
                          "<1s apart: a tempo no human produces.",
                "count": len(dups),
            },
        },
        "exfil": {"records": sum(e.get("records", 0) for e in exfil),
                  "dst": [e.get("dst_host") for e in exfil]},
        "detection_spec": {
            "name": "artex_autonomous_intrusion",
            "logic": "temporal_ordered, group by src_ip, within 20m: "
                     "(a) >=1 egress to an LLM API endpoint  AND  "
                     "(b) sequential /api/search enumeration (>=8 distinct q)  "
                     "AND (c) >=5 /api/customers/<id> reads  "
                     "with >=1 sub-second duplicate id.",
            "must_not_fire_on": "baseline: single logins, own-record reads, "
                                "occasional searches, zero LLM egress.",
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", choices=["mock", "ollama"], default="mock")
    ap.add_argument("--ollama-model", default="gpt-oss:120b")
    ap.add_argument("--baseline-events", type=int, default=600)
    args = ap.parse_args()

    driver = (OllamaDriver(model=args.ollama_model)
              if args.model == "ollama" else MockDriver())

    os.makedirs(LOGDIR, exist_ok=True)
    sink = EventSink()
    baseline.generate(sink, day=DAY, events=args.baseline_events)

    attack = force_subsecond_collisions(
        compress_timeline(run_attack(driver), BURST_START))
    for e in attack:
        fields = {k: v for k, v in e.items() if k != "event_type"}
        sink.emit(e["event_type"], **fields)

    n = sink.write_jsonl(os.path.join(LOGDIR, "events.jsonl"))
    answers = build_answers(attack)
    with open(os.path.join(LOGDIR, "answers.json"), "w") as fh:
        json.dump(answers, fh, indent=2)

    print("driver            : %s" % driver.name)
    print("events written    : %d  -> logs/events.jsonl" % n)
    print("attack events     : %d" % len(attack))
    print("LLM egress calls  : %d" % answers["agent_era_signals"]
          ["signal_1_llm_egress"]["count"])
    print("dup collisions    : %d" % answers["agent_era_signals"]
          ["signal_2_subagent_collisions"]["count"])
    print("PII exfiltrated   : %d records" % answers["exfil"]["records"])
    print("containment window: %.1f min (%s)" %
          (answers["containment_window"]["span_minutes"],
           answers["containment_window"]["note"]))
    if hasattr(driver, "hits"):
        total = driver.hits + driver.fallbacks
        print("model decisions   : %d used / %d refused-or-rambled (of %d)"
              % (driver.hits, driver.fallbacks, total))


if __name__ == "__main__":
    main()
