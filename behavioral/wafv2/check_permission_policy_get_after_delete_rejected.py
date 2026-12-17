"""permission-policy-get-after-delete-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permission-policy-get-after-delete-rejected"
GROUP = "permission"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
GONE_TEXT = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_rule_group(waf, name, rid):
    try:
        token = waf.get_rule_group(Name=name, Scope=SCOPE, Id=rid)["LockToken"]
        waf.delete_rule_group(Name=name, Scope=SCOPE, Id=rid, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise


def _policy_for(account, rule_group_arn, actions):
    partition = rule_group_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": actions,
        }],
    })


def _until_policy(waf, arn, want_actions):
    deadline = time.monotonic() + 60
    while True:
        doc = json.loads(waf.get_permission_policy(ResourceArn=arn)["Policy"])
        acts = doc["Statement"][0]["Action"]
        got = sorted([acts] if isinstance(acts, str) else acts)
        if got == sorted(want_actions):
            return doc
        if time.monotonic() > deadline:
            raise AssertionError(f"policy actions are {got!r}, expected {sorted(want_actions)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeletePermissionPolicy, GetPermissionPolicy on the rule group answers
    WAFNonexistentItemException while the rule group itself still reads and accepts a new policy.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-rgpolicy-")
    group = waf.create_rule_group(
        Name=name, Scope=SCOPE, Capacity=5, Tags=[{"Key": "sim2real", "Value": CHECK}],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "rgpolicy"},
    )["Summary"]
    ctx.on_cleanup(lambda rid=group["Id"]: _drop_rule_group(waf, name, rid))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", group["Id"]), (
        f"CreateRuleGroup returned Id {group['Id']!r}"
    )
    arn = group["ARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/rulegroup/"
        rf"{re.escape(name)}/{re.escape(group['Id'])}", arn), f"CreateRuleGroup ARN {arn!r}"

    first = ["wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:PutFirewallManagerRuleGroups"]
    waf.put_permission_policy(ResourceArn=arn, Policy=_policy_for(ctx.account, arn, first))
    doc = _until_policy(waf, arn, first)
    assert doc["Statement"][0]["Effect"] == "Allow", f"stored policy reads {doc!r}"

    waf.delete_permission_policy(ResourceArn=arn)
    got = _refusal(lambda: waf.get_permission_policy(ResourceArn=arn))
    assert got == (GONE, GONE_TEXT), f"GetPermissionPolicy after the delete answered {got!r}"

    kept = waf.get_rule_group(Name=name, Scope=SCOPE, Id=group["Id"])["RuleGroup"]
    assert (kept["Id"], kept["ARN"]) == (group["Id"], arn), (
        f"the rule group changed identity after its policy was deleted: {kept['Id']!r}"
    )

    second = first + ["wafv2:GetRuleGroup"]
    waf.put_permission_policy(ResourceArn=arn, Policy=_policy_for(ctx.account, arn, second))
    _until_policy(waf, arn, second)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
