"""tag-resources-partial-failure-names-only-the-missing-rule-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-partial-failure-names-only-the-missing-rule-group-rejected"
GROUP = "tagging"
SERVICES = ["network-firewall", "resourcegroupstaggingapi"]

_SETTLE_S = 120.0
_POLL_S = 2.0
_KEY = "sim2real-team"
_NOT_FOUND = "No object with the provided name or resource identifier was found"
_RULES = 'drop tcp 192.0.2.0/24 any -> any 23 (msg:"blocked"; sid:7201; rev:1;)'


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` must raise; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _own_tags(nfw, arn: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for page in nfw.get_paginator("list_tags_for_resource").paginate(ResourceArn=arn):
        found.update({t["Key"]: t["Value"] for t in page.get("Tags", [])})
    return found


def _until(read, settled, what: str, budget_s: float):
    """``read()`` once ``settled`` holds for it; raises naming the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not settled(value):
        assert time.monotonic() < deadline, f"{what} did not settle in {budget_s:.0f} s: {value!r}"
        time.sleep(_POLL_S)
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources over an own rule group and a rule group ARN that names nothing tags the first,
    which Network Firewall then reports, and lists only the second in FailedResourcesMap.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    nfw, rgt = ctx.client("network-firewall"), ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-nfwtag-rg-")

    made = nfw.create_rule_group(
        RuleGroupName=name, Type="STATEFUL", Capacity=10,
        RuleGroup={"RulesSource": {"RulesString": _RULES}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = made["RuleGroupResponse"]["RuleGroupArn"]
    ctx.on_cleanup(_gone(lambda: nfw.delete_rule_group(RuleGroupArn=arn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:network-firewall:{re.escape(ctx.region)}:{ctx.account}:stateful-rulegroup/"
        rf"{re.escape(name)}", arn,
    ), "CreateRuleGroup returned an ARN that does not name the group in this account and Region"
    missing = f"{arn}-absent"

    left = ctx.time_left()
    budget = _SETTLE_S if left is None else max(5.0, min(_SETTLE_S, left - 60.0))

    answer = rgt.tag_resources(ResourceARNList=[arn, missing], Tags={_KEY: "blue"})
    failed = answer.get("FailedResourcesMap", {})
    assert sorted(failed) == [missing], (
        f"FailedResourcesMap named {len(failed)} ARN(s); the missing one among them: "
        f"{missing in failed}, the own one among them: {arn in failed}"
    )
    entry = failed[missing]
    got = (entry.get("StatusCode"), entry.get("ErrorCode"), entry.get("ErrorMessage"))
    assert got == (400, "ResourceNotFoundException", _NOT_FOUND), (
        f"the missing rule group failed with {got!r}"
    )

    tagged = _until(lambda: _own_tags(nfw, arn), lambda t: t.get(_KEY) == "blue",
                    "the tag on the own rule group", budget)
    assert tagged == {"sim2real": CHECK, _KEY: "blue"}, f"the own rule group holds {tagged!r}"

    still_missing = _refusal(lambda: nfw.describe_rule_group(RuleGroupArn=missing))
    assert still_missing == ("ResourceNotFoundException", _NOT_FOUND), (
        f"DescribeRuleGroup of the failed ARN answered {still_missing!r}"
    )

    removed = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[_KEY])
    assert removed.get("FailedResourcesMap", {}) == {}, (
        f"UntagResources of the own rule group failed: {removed['FailedResourcesMap']!r}"
    )
    untagged = _until(lambda: _own_tags(nfw, arn), lambda t: _KEY not in t,
                      "the untag of the own rule group", budget)
    assert untagged == {"sim2real": CHECK}, f"after the untag the rule group holds {untagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
