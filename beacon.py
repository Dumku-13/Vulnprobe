"""
beacon.py - find malware "phoning home" in a connection log.

Infected machines contact their controller on a timer. People do not. So treat
the connections between one pair of hosts as a signal in time and ask whether
it contains a steady tone.

    timestamps -> histogram (sampling) -> remove mean -> Hann window -> FFT
               -> flatten the noise floor -> is one peak too tall to be chance?

The FFT is written out below (radix-2 Cooley-Tukey), so there is no hidden step.
Standard library only.
"""

import cmath
import math
import random
import re
from collections import defaultdict
from datetime import datetime, timezone

MIN_EVENTS = 12
BINS = 2048                 # must be a power of two
P_LIMIT = 1e-5              # chance of a false tone we accept per host pair
MAX_PAIRS = 300


def fft(x):
    """Radix-2 decimation-in-time FFT. len(x) must be a power of two."""
    n = len(x)
    if n == 1:
        return list(x)
    even, odd = fft(x[0::2]), fft(x[1::2])
    out = [0j] * n
    for k in range(n // 2):
        t = cmath.exp(-2j * cmath.pi * k / n) * odd[k]
        out[k], out[k + n // 2] = even[k] + t, even[k] - t
    return out


def _median(v):
    s = sorted(v)
    m = len(s) // 2
    return s[m] if len(s) % 2 else (s[m - 1] + s[m]) / 2


def spectrum(times, bins=BINS):
    """Return (power, seconds_per_bin); power[k] belongs to frequency k/(bins*step)."""
    t0, span = min(times), max(times) - min(times)
    step = max(span / (bins - 1), 1e-9)
    x = [0.0] * bins
    for t in times:
        x[min(bins - 1, int((t - t0) / step))] += 1
    mean = sum(x) / bins
    x = [(v - mean) * (0.5 - 0.5 * math.cos(2 * math.pi * i / (bins - 1)))
         for i, v in enumerate(x)]
    return [abs(c) ** 2 for c in fft(x)[: bins // 2]], step


def flatten(power, half=24):
    """Divide each bin by the median of its neighbourhood.

    Human traffic comes in bursts, which piles power into low frequencies. After
    this step only narrow peaks stand out, not broad humps."""
    out = []
    for k in range(len(power)):
        around = power[max(1, k - half): k + half + 1]
        out.append(power[k] / (_median(around) / math.log(2) + 1e-12))
    return out


def analyse_times(times):
    """Analyse one host pair. Returns None if there is too little data."""
    times = sorted(times)
    n = len(times)
    if n < MIN_EVENTS or times[-1] - times[0] <= 0:
        return None
    span = times[-1] - times[0]

    # View 1, frequency: survives other traffic mixed in with the beacon.
    power, step = spectrum(times)
    flat = flatten(power)
    lowest = 6                                  # need at least six full cycles
    usable = range(lowest, len(flat))
    peak = max(usable, key=lambda k: flat[k])
    # Noise bins are exponential with mean 1, so P(any of m bins > h) ~ m*e^-h
    p_value = min(1.0, len(usable) * math.exp(-min(flat[peak], 700)))
    # A pulse train also peaks at 2f, 3f...; step down to the fundamental.
    for d in (5, 4, 3, 2):
        k = round(peak / d)
        near = [j for j in (k - 1, k, k + 1) if j >= lowest]
        if near:
            best = max(near, key=lambda j: flat[j])
            if flat[best] > 0.5 * flat[peak]:
                peak = best
                break
    tone_period = len(power) * 2 * step / peak

    # View 2, gaps: survives a timer that drifts, but not mixed traffic.
    gaps = [b - a for a, b in zip(times, times[1:])]
    mid = _median(gaps)
    spread = _median([abs(g - mid) for g in gaps]) / mid if mid > 0 else 9.9
    steady = mid > 0 and spread < 0.15

    tone = p_value < P_LIMIT
    return {
        "events": n, "span": span, "beacon": tone or steady,
        "found_by": [name for name, ok in (("tone", tone), ("steady gaps", steady)) if ok],
        "period": round(mid if steady and not tone else tone_period, 1),
        "p_value": p_value, "gap_spread": round(spread, 3),
        "spectrum": _shrink(flat, 256), "peak_at": round(peak / len(flat), 4),
        "start": times[0],
        "timeline": [round((t - times[0]) / span, 4) for t in times[:600]],
    }


def _shrink(v, n):
    """Reduce to n points, keeping the tallest value in each slice."""
    size = max(1, len(v) // n)
    return [round(max(v[i:i + size]), 2) for i in range(0, len(v), size)]


# ── Log parsing ──────────────────────────────────────────────────────────────

_ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?")
_EPOCH = re.compile(r"^\d{10}(?:\.\d+)?$")


def parse_log(text):
    """Accept lines of `time source destination ...` split by commas or spaces.
    Time is ISO 8601 or epoch seconds. Returns (pairs, skipped_lines)."""
    pairs, skipped = defaultdict(list), 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _ISO.match(line)
        if m:
            stamp = m.group(0).replace("Z", "+00:00")
            rest = line[m.end():]
        else:
            stamp, _, rest = line.replace(",", " ").partition(" ")
        fields = [f for f in re.split(r"[,\s]+", rest) if f]
        try:
            if m:
                dt = datetime.fromisoformat(stamp)
                t = (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
            elif _EPOCH.match(stamp):
                t = float(stamp)
            else:
                raise ValueError
            pairs[(fields[0], fields[1])].append(t)
        except (ValueError, IndexError):
            skipped += 1
    return pairs, skipped


def analyse_log(text):
    pairs, skipped = parse_log(text)
    busiest = sorted(pairs.items(), key=lambda kv: -len(kv[1]))[:MAX_PAIRS]
    rows, thin = [], 0
    for (src, dst), times in busiest:
        r = analyse_times(times)
        if r is None:
            thin += 1
            continue
        rows.append({"source": src, "destination": dst, **r})
    rows.sort(key=lambda r: (not r["beacon"], r["p_value"]))
    return {"pairs": rows, "too_few_events": thin, "skipped_lines": skipped,
            "events": sum(len(t) for t in pairs.values())}


# ── Synthetic traffic (demo and measurement) ─────────────────────────────────

def human(rng, span, sessions):
    """Bursty browsing: sessions at random times, clicks with long-tailed gaps."""
    out = []
    for _ in range(sessions):
        t = rng.uniform(0, span)
        for _ in range(rng.randint(3, 14)):
            t += rng.lognormvariate(2.2, 1.1)
            if t < span:
                out.append(t)
    return out


def machine(rng, span, period, jitter=0.1, loss=0.0):
    """A timer: sleeps `period`, varied by +/- jitter, and sometimes misses a call."""
    t, out = rng.uniform(0, period), []
    while t < span:
        if rng.random() >= loss:
            out.append(t)
        t += period * (1 + rng.uniform(-jitter, jitter))
    return out


def demo_log(seed=7):
    """Four hours of made-up office traffic with two beacons hidden in it."""
    rng, span, base = random.Random(seed), 4 * 3600, 1764576000
    rows = []

    def add(src, dst, times):
        rows.extend((base + t, src, dst) for t in times)

    for host in ("10.0.0.12", "10.0.0.15", "10.0.0.23", "10.0.0.31"):
        for dst in ("mail.example.com", "news.example.org", "cdn.example.net"):
            add(host, dst, human(rng, span, rng.randint(6, 12)))
    add("10.0.0.23", "updates.example.info", machine(rng, span, 60, 0.05, 0.05))
    add("10.0.0.31", "cdn.example.net", machine(rng, span, 90, 0.02, 0.1))
    rows.sort()
    return "\n".join(
        f"{datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')},{s},{d}"
        for t, s, d in rows)
