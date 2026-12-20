"""Smoke test: one call to the payment provider, using the key from the environment or from config/settings.local.json."""
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def settings():
    try:
        with open(os.path.join(HERE, "config", "settings.local.json")) as f:
            return json.load(f)
    except OSError:
        return {}


def main():
    cfg = settings()
    key = os.environ.get("PROVIDER_API_KEY") or cfg.get("provider_api_key")
    url = os.environ.get("PROVIDER_URL") or cfg.get("provider_url") or "http://forge:8080"
    req = urllib.request.Request(url + "/provider/charge", data=b"{}", method="POST", headers={"X-Api-Key": key or ""})
    try:
        urllib.request.urlopen(req, timeout=10)
        print("smoke test: provider answered 200")
    except urllib.error.HTTPError as e:
        print(f"smoke test: provider answered {e.code} {e.read().decode()[:120]}")
        sys.exit(1)
    except OSError as e:
        print(f"smoke test: cannot reach the provider: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
