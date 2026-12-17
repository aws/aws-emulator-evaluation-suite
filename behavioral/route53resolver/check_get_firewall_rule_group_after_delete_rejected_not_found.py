"""get-firewall-rule-group-after-delete-rejected-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-firewall-rule-group-after-delete-rejected-not-found"
GROUP = "firewall-rule-group"
SERVICES = ["route53resolver"]

_MARK = [{"Key": "sim2real", "Value": "firewall-rule-group-gone"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message before the trace id)`` of the error ``fn`` raises; a success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.partition(" Trace Id: ")[0]
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


def _read_until_refused(read, budget_s: float) -> ClientError:
    """Read until the read is refused; a group still DELETING is read again."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = read()["FirewallRuleGroup"]["Status"]
        except ClientError as exc:
            return exc
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted rule group still reads as {status!r} after {budget_s}s")
        time.sleep(1)


def _listed_ids(r53) -> set:
    ids = set()
    for page in r53.get_paginator("list_firewall_rule_groups").paginate():
        ids.update(item["Id"] for item in page["FirewallRuleGroups"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteFirewallRuleGroup completes, GetFirewallRuleGroup and a second delete of that id
    are refused with ResourceNotFoundException naming the id, and the group leaves the list.
    """
    r53 = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-gone-frg-")
    group = r53.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-gone-crid-"), Name=name, Tags=_MARK
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id has shape {group_id!r}"

    live = r53.get_firewall_rule_group(FirewallRuleGroupId=group_id)["FirewallRuleGroup"]
    assert (live["Id"], live["Name"]) == (group_id, name), (
        f"the live group reads as {live['Id']!r}/{live['Name']!r}, expected its own id and {name!r}"
    )

    r53.delete_firewall_rule_group(FirewallRuleGroupId=group_id)

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    gone = _read_until_refused(lambda: r53.get_firewall_rule_group(FirewallRuleGroupId=group_id), budget)
    code = gone.response["Error"]["Code"]
    head = gone.response["Error"].get("Message", "").partition(" Trace Id: ")[0]
    expected = f'[RSLVR-02025] Can’t find the resource with ID "{group_id}".'
    assert (code, head) == ("ResourceNotFoundException", expected), (
        f"reading the deleted group gave {code!r} {head!r}, expected ResourceNotFoundException {expected!r}"
    )

    again = _refusal(lambda: r53.delete_firewall_rule_group(FirewallRuleGroupId=group_id))
    assert again == ("ResourceNotFoundException", expected), (
        f"deleting the deleted group again gave {again!r}, expected ResourceNotFoundException {expected!r}"
    )

    deadline = time.monotonic() + budget
    while group_id in _listed_ids(r53):
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted group is still listed after {budget}s")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
