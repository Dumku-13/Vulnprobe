"""
Measure beacon.py on synthetic traffic and save the numbers the Signals page shows.

    python experiments/beacon_eval.py            (about a minute)

Question: how much timer jitter, and how much ordinary traffic mixed into the
same connection, can the detector take? And how often does it accuse a human?
Three methods are compared on identical data: gaps only, tone (FFT) only, both.
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import beacon

SPAN, TRIALS, HUMANS = 4 * 3600, 40, 400


def methods(times):
    r = beacon.analyse_times(times)
    by = r["found_by"] if r else []
    return "steady gaps" in by, "tone" in by, bool(by)


def rate(make, trials):
    hits = [0, 0, 0]
    for i in range(trials):
        for j, ok in enumerate(methods(make(random.Random(1000 + i)))):
            hits[j] += ok
    return dict(zip(("gaps", "tone", "both"), (round(h / trials, 3) for h in hits)))


def main():
    jitter = [{"x": j, **rate(lambda r: beacon.machine(r, SPAN, 60, j, 0.05), TRIALS)}
              for j in (0, .05, .1, .2, .3, .4, .5)]
    mixed = [{"x": s, **rate(lambda r: beacon.machine(r, SPAN, 60, .05, .05)
                             + beacon.human(r, SPAN, s), TRIALS)}
             for s in (0, 5, 10, 20, 40, 80)]
    false = rate(lambda r: beacon.human(r, SPAN, r.randint(5, 40)), HUMANS)
    out = {"trials": TRIALS, "human_trials": HUMANS, "jitter": jitter, "mixed": mixed,
           "false_alarms": false}
    with open(os.path.join(HERE, "beacon_eval.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
