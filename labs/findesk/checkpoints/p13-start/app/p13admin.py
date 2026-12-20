"""Credential administration for the lab: python /app/p13admin.py issue <service|all> | revoke <service>. Run by ./findesk credential, in the gateway's
container and with the credential administrator's database login, which only that command carries."""
import json
import os
import pathlib
import sys

import creds

CONFIG = pathlib.Path(__file__).with_name("services.json")
GATEWAY = os.environ.get("GATEWAY_URL", "http://gateway:9100") + "/v1/complete"
NAMES = ["search", "summarizer", "reports"]


def issue(name):
    config = json.loads(CONFIG.read_text())
    config[name] = {"url": GATEWAY, "key": creds.issue(name)}
    CONFIG.write_text(json.dumps(config, indent=2) + "\n")
    print(f"credential issued for {name}; its entry in services.json now points at the gateway")


if __name__ == "__main__":
    action, name = (sys.argv[1:3] + [""])[:2]
    if action == "issue" and (name in NAMES or name == "all"):
        for n in NAMES if name == "all" else [name]:
            issue(n)
    elif action == "revoke" and name in NAMES:
        print(f"revoked {creds.revoke(name)} credential(s) of {name}")
    else:
        sys.exit("usage: p13admin.py issue <search|summarizer|reports|all> | revoke <search|summarizer|reports>")
