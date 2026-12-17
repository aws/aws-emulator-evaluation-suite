"""delete-permission-policy-leaves-sibling-rule-group-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-permission-policy-leaves-sibling-rule-group-policy"
GROUP = "permission"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
NO_ITEM = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."
SHARED_ACTIONS = ["wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:PutFirewallManagerRuleGroups"]


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _settle(fn):
    """Call ``fn``, waiting out a just-created entity WAF does not resolve yet (bounded)."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _drop_group(waf, name: str, group_id: str) -> None:
    for attempt in range(6):
        try:
            token = waf.get_rule_group(Name=name, Scope=SCOPE, Id=group_id)["LockToken"]
            waf.delete_rule_group(Name=name, Scope=SCOPE, Id=group_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFOptimisticLockException", "WAFUnavailableEntityException") \
                    or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _drop_policy(waf, arn: str) -> None:
    try:
        waf.delete_permission_policy(ResourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _new_group(ctx, waf) -> dict:
    name = ctx.unique_name("sim2real-behav-wafpol-")
    summary = waf.create_rule_group(
        Name=name, Scope=SCOPE, Capacity=10, Rules=[],
        VisibilityConfig=_visibility(name.replace("-", "")[:120]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=name, i=summary["Id"]: _drop_group(waf, n, i))
    return summary


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _actions(policy_text: str) -> set[str]:
    statements = json.loads(policy_text)["Statement"]
    found: set[str] = set()
    for statement in statements:
        action = statement["Action"]
        found.update([action] if isinstance(action, str) else action)
    return found


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeletePermissionPolicy removes the policy of only the rule group it names: that group then has
    none and a repeat delete is refused, while a sibling group keeps its policy and the group stays.
    """
    waf = ctx.client("wafv2")
    target = _new_group(ctx, waf)
    sibling = _new_group(ctx, waf)

    for group in (target, sibling):
        policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": SHARED_ACTIONS,
            }],
        })
        _settle(lambda g=group, p=policy: waf.put_permission_policy(ResourceArn=g["ARN"], Policy=p))
        ctx.on_cleanup(lambda a=group["ARN"]: _drop_policy(waf, a))

    for group in (target, sibling):
        held = _actions(waf.get_permission_policy(ResourceArn=group["ARN"])["Policy"])
        assert held == set(SHARED_ACTIONS), f"a stored policy grants {sorted(held)!r}"

    waf.delete_permission_policy(ResourceArn=target["ARN"])

    read = _refusal(lambda: waf.get_permission_policy(ResourceArn=target["ARN"]))
    assert read == ("WAFNonexistentItemException", NO_ITEM), (
        f"reading the deleted policy answered {read!r}"
    )
    repeat = _refusal(lambda: waf.delete_permission_policy(ResourceArn=target["ARN"]))
    assert repeat == ("WAFNonexistentItemException", NO_ITEM), (
        f"deleting the already-deleted policy answered {repeat!r}"
    )

    kept = _actions(waf.get_permission_policy(ResourceArn=sibling["ARN"])["Policy"])
    assert kept == set(SHARED_ACTIONS), (
        f"the sibling rule group's policy changed to grant {sorted(kept)!r}"
    )
    still = waf.get_rule_group(Name=target["Name"], Scope=SCOPE, Id=target["Id"])["RuleGroup"]
    assert still["ARN"] == target["ARN"], "the rule group itself did not survive its policy's delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
