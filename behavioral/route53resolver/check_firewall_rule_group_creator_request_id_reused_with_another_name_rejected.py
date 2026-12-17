"""firewall-rule-group-creator-request-id-reused-with-another-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-rule-group-creator-request-id-reused-with-another-name-rejected"
GROUP = "idempotency"
SERVICES = ["route53resolver"]


def _drop(r53r, group_id):
    """Delete one rule group; only its own not-found code counts as already gone."""
    try:
        r53r.delete_firewall_rule_group(FirewallRuleGroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(ctx, r53r, fn):
    """``(code, message)`` of the refused create; an unexpected success is torn down and fails."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message", "")
    gid = made["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda g=gid: _drop(r53r, g))
    raise AssertionError(f"expected the create to be refused, it made {made['FirewallRuleGroup']!r}")


def _ids_named(r53r, name):
    """Ids of every rule group of this account whose Name is ``name``, across all pages."""
    pages = r53r.get_paginator("list_firewall_rule_groups").paginate()
    return [g["Id"] for page in pages for g in page["FirewallRuleGroups"] if g["Name"] == name]


def _until(fn, done, timeout_s=60.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return the result, or fail at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreatorRequestId already used for one rule group refuses a create naming another group
    (ValidationException naming the first group's id); that name is created only under a new id.
    """
    r53r = ctx.client("route53resolver")
    token = ctx.unique_name("sim2real-behav-frg-crid-")
    first_name = ctx.unique_name("sim2real-behav-frg-one-")
    second_name = ctx.unique_name("sim2real-behav-frg-two-")
    labels = [{"Key": "sim2real", "Value": first_name}]

    made = r53r.create_firewall_rule_group(CreatorRequestId=token, Name=first_name, Tags=labels)
    gid = made["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda g=gid: _drop(r53r, g))
    assert made["FirewallRuleGroup"]["Name"] == first_name, f"created {made['FirewallRuleGroup']!r}"
    assert gid.startswith("rslvr-frg-") and len(gid) == 26, f"rule group id {gid!r}"

    code, message = _refusal(ctx, r53r, lambda: r53r.create_firewall_rule_group(
        CreatorRequestId=token, Name=second_name, Tags=labels))
    # AWS appends a per-request trace id, which no other call returns, after the fixed text.
    stem, sep, trace = message.partition(" Trace Id: ")
    want = ("ValidationException",
            f'[RSLVR-02000] A creator request ID with this name already exists: "{gid}". '
            "Enter a different name.")
    assert (code, stem) == want, f"refusal {(code, message)!r}, expected {want!r} + a trace id"
    assert sep and re.fullmatch(r'"[^"\s]+"', trace), f"refusal trace id part {trace!r}"

    # The refused create made nothing: the first group is unchanged and no group has the new name.
    kept = r53r.get_firewall_rule_group(FirewallRuleGroupId=gid)["FirewallRuleGroup"]
    assert (kept["Name"], kept["CreatorRequestId"]) == (first_name, token), f"first group {kept!r}"
    assert _ids_named(r53r, second_name) == [], f"a group named {second_name!r} exists"

    # Control: the same name under a request id of its own is created as a separate group.
    fresh = ctx.unique_name("sim2real-behav-frg-crid-")
    other = r53r.create_firewall_rule_group(CreatorRequestId=fresh, Name=second_name, Tags=labels)
    oid = other["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda g=oid: _drop(r53r, g))
    assert oid != gid and other["FirewallRuleGroup"]["Name"] == second_name, (
        f"the control create answered {other['FirewallRuleGroup']!r}"
    )
    listed = _until(lambda: _ids_named(r53r, second_name), bool)
    assert listed == [oid], f"groups named {second_name!r}: {listed!r}, expected [{oid!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
