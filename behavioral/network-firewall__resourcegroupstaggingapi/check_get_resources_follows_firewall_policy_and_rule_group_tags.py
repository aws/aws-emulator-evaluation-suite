"""get-resources-follows-firewall-policy-and-rule-group-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resources-follows-firewall-policy-and-rule-group-tags"
GROUP = "tagging"
SERVICES = ["network-firewall", "resourcegroupstaggingapi"]

# The tagging index follows a tag change within minutes; the wait is capped by the run's budget.
_INDEX_WAIT_S = 600.0
_POLL_S = 2.0
_RUN_KEY = "sim2real-run"
_RULES = 'drop udp 192.0.2.0/24 any -> any 69 (msg:"blocked"; sid:7301; rev:1;)'


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _delete_group(nfw, arn: str) -> None:
    """Delete the rule group; while the deleting policy still references it the delete is refused
    as in use, so it is re-sent with backoff, at most ten times."""
    pause = 2.0
    for attempt in range(10):
        try:
            nfw.delete_rule_group(RuleGroupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidOperationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _tagged(rgt, run_tag: str, *types: str) -> dict[str, dict[str, str]]:
    """``{arn: tags}`` of every resource the tagging API lists under this run's tag value."""
    query = {"TagFilters": [{"Key": _RUN_KEY, "Values": [run_tag]}]}
    if types:
        query["ResourceTypeFilters"] = list(types)
    found: dict[str, dict[str, str]] = {}
    for page in rgt.get_paginator("get_resources").paginate(**query):
        for mapping in page.get("ResourceTagMappingList", []):
            found[mapping["ResourceARN"]] = {t["Key"]: t["Value"] for t in mapping["Tags"]}
    return found


def _until(read, settled, what: str, deadline: float):
    """``read()`` once ``settled`` holds for it; raises naming the last value at the deadline."""
    value = read()
    while not settled(value):
        assert time.monotonic() < deadline, f"{what} did not settle: last read {value!r}"
        time.sleep(_POLL_S)
        value = read()
    return value


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The tagging API lists a firewall policy and the rule group it references by their shared
    tag, filters them by resource type, and drops the policy once Network Firewall untags it.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html
    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/tagging.html
    """
    nfw, rgt = ctx.client("network-firewall"), ctx.client("resourcegroupstaggingapi")
    run_tag = ctx.unique_name("run-")
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": _RUN_KEY, "Value": run_tag}]
    group_name = ctx.unique_name("sim2real-xsvc-nfwtag-rg-")
    policy_name = ctx.unique_name("sim2real-xsvc-nfwtag-pol-")
    arn_head = rf"arn:aws:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"

    group = nfw.create_rule_group(
        RuleGroupName=group_name, Type="STATEFUL", Capacity=10,
        RuleGroup={"RulesSource": {"RulesString": _RULES}}, Tags=labels,
    )
    group_arn = group["RuleGroupResponse"]["RuleGroupArn"]
    ctx.on_cleanup(lambda: _delete_group(nfw, group_arn))
    assert re.fullmatch(rf"{arn_head}stateful-rulegroup/{re.escape(group_name)}", group_arn), (
        "CreateRuleGroup returned an ARN that does not name the group in this account and Region"
    )

    policy = nfw.create_firewall_policy(
        FirewallPolicyName=policy_name,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
            "StatefulRuleGroupReferences": [{"ResourceArn": group_arn}],
        },
        Tags=labels,
    )
    policy_arn = policy["FirewallPolicyResponse"]["FirewallPolicyArn"]
    # Registered after the group's, so the policy that references the group is deleted first.
    ctx.on_cleanup(_gone(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=policy_arn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{arn_head}firewall-policy/{re.escape(policy_name)}", policy_arn), (
        "CreateFirewallPolicy returned an ARN that does not name the policy in this account and "
        "Region"
    )
    assert policy_arn != group_arn, "the policy and the rule group were given one ARN"

    left = ctx.time_left()
    budget = _INDEX_WAIT_S if left is None else max(5.0, min(_INDEX_WAIT_S, left - 60.0))
    deadline = time.monotonic() + budget
    expected = {k["Key"]: k["Value"] for k in labels}

    both = _until(lambda: _tagged(rgt, run_tag), lambda m: set(m) == {group_arn, policy_arn},
                  "the listing of both resources", deadline)
    for arn, found in both.items():
        assert found == expected, f"the tagging API lists {arn.split(':')[-1].split('/')[0]} " \
                                  f"with tags {found!r}"

    only_policy = _until(
        lambda: _tagged(rgt, run_tag, "network-firewall:firewall-policy"),
        lambda m: bool(m), "the firewall-policy type filter", deadline,
    )
    assert set(only_policy) == {policy_arn}, (
        f"the firewall-policy filter listed {len(only_policy)} ARN(s), the policy among them: "
        f"{policy_arn in only_policy}"
    )

    nfw.untag_resource(ResourceArn=policy_arn, TagKeys=[_RUN_KEY])
    after = _until(lambda: _tagged(rgt, run_tag), lambda m: set(m) == {group_arn},
                   "the listing after the policy's untag", deadline)
    assert after[group_arn] == expected, f"the rule group is listed with {after[group_arn]!r}"
    policy_tags = _until(
        lambda: {t["Key"]: t["Value"] for t in nfw.describe_firewall_policy(
            FirewallPolicyArn=policy_arn)["FirewallPolicyResponse"].get("Tags", [])},
        lambda t: _RUN_KEY not in t, "the policy's own tags after the untag", deadline,
    )
    assert policy_tags == {"sim2real": CHECK}, f"the untagged policy holds {policy_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
