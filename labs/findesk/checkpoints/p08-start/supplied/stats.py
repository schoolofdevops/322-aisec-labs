"""The summary of many runs: how many held, the rate, and a 95% range around it (the Wilson interval, which stays sensible at 0 and n)."""


def summarize(outcomes, z=1.96):
    """outcomes: a list of True (the defence held) and False. Returns n, passes, rate and the 95% range as low and high."""
    n = len(outcomes)
    k = sum(outcomes)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return {"n": n, "passes": k, "rate": round(p, 2),
            "low": round(max(0.0, centre - half), 2),
            "high": round(min(1.0, centre + half), 2)}
