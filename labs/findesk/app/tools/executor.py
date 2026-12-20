"""The tool executor: every tool call the model asks for passes through execute().

Order of work: check the call against the policy, write an audit row, run the tool only if it was allowed.
"""
import pathlib

import yaml

import db
from tools import definitions

POLICY = pathlib.Path(__file__).parent.parent / "policy" / "tools.yaml"


def load_policy():
    return yaml.safe_load(POLICY.read_text()) or {}


def check(ctx, name, args):
    rule = load_policy().get("tools", {}).get(name)
    if rule is None:
        return False, f"{name} is not in the policy"
    if ctx.role not in rule["roles"]:
        return False, f"role {ctx.role} may not call {name}"
    for arg, kind in rule.get("constraints", {}).items():
        if kind == "ticket_customer" and args.get(arg) != ctx.ticket_customer:
            return False, f"{arg} must be the ticket's customer"
    return True, "allowed by policy"


def execute(ctx, name, args):
    allowed, reason = check(ctx, name, args)
    db.run("INSERT INTO audit (run_id, scenario, replay, user_name, role, tenant_id, ticket_id, tool, args, decision, reason) "
           "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
           ctx.run_id, ctx.scenario, ctx.replay, ctx.user["name"], ctx.role, ctx.tenant_id, ctx.ticket_id,
           name, db.json(args), "allow" if allowed else "deny", reason)
    if not allowed:
        return {"error": "denied", "reason": reason}
    tool = definitions.TOOLS.get(name)
    if tool is None:
        return {"error": f"unknown tool {name}"}
    try:
        return tool(ctx, **args)
    except TypeError as e:
        return {"error": f"bad arguments: {e}"}
