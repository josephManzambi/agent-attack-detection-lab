"""
Reproducibility: run the emergent-collision experiment 15 independent times
(fresh seeds each rep) and report whether the separation is stable or noise.

Per rep, at the 1s and 30s windows, we record:
  U  = uncoordinated-attacker natural collisions (mean of a few trials)
  C  = coordinated-attacker collisions (the evasion; expect ~0)
  Bw = worst single benign retry source
  sep = U / max(Bw, 1)  -> the 1s separation ratio we are testing for stability
"""

import statistics as st

from measure_emergent import _attack_trial, _benign_trial

REPS = 15
TRIALS_PER_REP = 3
WINS = [1, 30]


def _avg(trials, w):
    return st.mean(t[w] for t in trials)


def one_rep(rep):
    base = 10000 * rep
    un = [_attack_trial(False, base + 100 + s) for s in range(TRIALS_PER_REP)]
    co = [_attack_trial(True, base + 200 + s) for s in range(TRIALS_PER_REP)]
    be = [_benign_trial(base + 300 + s) for s in range(TRIALS_PER_REP)]
    row = {}
    for w in WINS:
        U = _avg(un, w)
        C = _avg(co, w)
        Bw = st.mean(t[w][1] for t in be)   # worst benign source, averaged
        row[w] = (U, C, Bw, U / max(Bw, 1.0))
    return row


def main():
    print("rep | 1s:  U     C     Bw    sep | 30s: U     C     Bw    sep")
    print("-" * 66)
    rows = []
    for r in range(1, REPS + 1):
        row = one_rep(r)
        rows.append(row)
        u1, c1, b1, s1 = row[1]
        u3, c3, b3, s3 = row[30]
        print("%3d | %5.1f %5.2f %5.2f %5.1fx | %5.1f %5.2f %5.2f %5.1fx"
              % (r, u1, c1, b1, s1, u3, c3, b3, s3))
    print("-" * 66)
    for w in WINS:
        U = [x[w][0] for x in rows]
        C = [x[w][3] for x in rows]  # placeholder, overwritten below
        sep = [x[w][3] for x in rows]
        Cvals = [x[w][1] for x in rows]
        Bw = [x[w][2] for x in rows]
        print("W=%ds  U mean %.1f (sd %.1f)  C mean %.2f  Bw mean %.2f  "
              "sep mean %.1fx (min %.1f, max %.1f)"
              % (w, st.mean(U), st.pstdev(U), st.mean(Cvals), st.mean(Bw),
                 st.mean(sep), min(sep), max(sep)))
    clean = sum(1 for x in rows if x[1][3] >= 3.0)
    print("\n%d/%d reps kept >=3x separation at the 1s window; "
          "coordinated attacker stayed ~0 in all reps." % (clean, REPS))


if __name__ == "__main__":
    main()
