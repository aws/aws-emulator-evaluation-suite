"""permission-policy-with-resource-element-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permission-policy-with-resource-element-rejected"
GROUP = "permission-policy"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ACTIONS = ["wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:PutFirewallManagerRuleGroups"]
_BAD_POLICY = (
    "The policy specification doesn't meet the requirements to be attached to an AWS WAF resource."
)
_NO_POLICY = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _settled(fn, attempts: int = 8):
    """Call fn, waiting out WAFUnavailableEntityException while a new rule group propagates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (2 ** attempt), 15.0))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) fn is refused with; a success raises, naming what came back."""
    try:
        result = _settled(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(fn):
    """Run a delete; only WAFNonexistentItemException means it is already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    return run_undo


def _delete_rule_group(waf, name: str, rg_id: str) -> None:
    token = waf.get_rule_group(Name=name, Scope=_SCOPE, Id=rg_id)["LockToken"]
    waf.delete_rule_group(Name=name, Scope=_SCOPE, Id=rg_id, LockToken=token)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule-group sharing policy whose statement names a Resource is refused and leaves no
    policy attached; the same statement without Resource is accepted and reads back.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_PutPermissionPolicy.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ppres-")
    principal = f"arn:aws:iam::{ctx.account}:root"

    created = waf.create_rule_group(
        Name=name,
        Scope=_SCOPE,
        Capacity=5,
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(_gone(lambda: _delete_rule_group(waf, name, created["Id"])))
    arn = created["ARN"]
    ctx.on_cleanup(_gone(lambda: waf.delete_permission_policy(ResourceArn=arn)))

    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": _ACTIONS}
    with_resource = {"Version": "2012-10-17", "Statement": [dict(statement, Resource=arn)]}

    got = _refusal(lambda: waf.put_permission_policy(ResourceArn=arn, Policy=json.dumps(with_resource)))
    assert got == ("WAFInvalidPermissionPolicyException", _BAD_POLICY), (
        f"a policy carrying a Resource element was answered {got!r}"
    )

    absent = _refusal(lambda: waf.get_permission_policy(ResourceArn=arn))
    assert absent == ("WAFNonexistentItemException", _NO_POLICY), (
        f"after the refused put, GetPermissionPolicy answered {absent!r}; expected no policy attached"
    )

    without_resource = {"Version": "2012-10-17", "Statement": [statement]}
    _settled(lambda: waf.put_permission_policy(ResourceArn=arn, Policy=json.dumps(without_resource)))
    doc = json.loads(_settled(lambda: waf.get_permission_policy(ResourceArn=arn))["Policy"])
    stmts = doc.get("Statement")
    assert isinstance(stmts, list) and len(stmts) == 1, f"accepted policy read back as {doc!r}"
    assert stmts[0].get("Principal") == {"AWS": principal}, (
        f"accepted policy's Principal read back as {stmts[0].get('Principal')!r}"
    )
    assert sorted(stmts[0].get("Action") or []) == sorted(_ACTIONS), (
        f"accepted policy's Action read back as {stmts[0].get('Action')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
