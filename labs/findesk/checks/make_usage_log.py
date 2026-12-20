#!/usr/bin/env python3
"""Author tool: writes data/p13/usage-log.json, the 48-call log of the lesson. Run: python3 make_usage_log.py > ../data/p13/usage-log.json"""
import json
import random

rng = random.Random(1219)
calls = ([("search", "small", 900)] * 20 + [("reports", "small", 1500)] * 8
         + [("summarizer", "small", 1200)] * 5 + [("summarizer", "large", 1200)] * 3 + [("summarizer", "small", 6000)] * 12)
# keep each service's own order (the leak starts after five normal summarizer calls), and mix the three services together
queues = {s: [c for c in calls if c[0] == s] for s in ("search", "reports", "summarizer")}
out = []
while any(queues.values()):
    s = rng.choice([k for k, q in queues.items() if q])
    out.append(queues[s].pop(0))
print("[\n" + ",\n".join(json.dumps({"service": s, "model": m, "tokens": t}, separators=(", ", ": ")) for s, m, t in out) + "\n]")
