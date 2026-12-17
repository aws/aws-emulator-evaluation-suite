"""permission-policy-get-returns-each-statement-member-and-put-replaces-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permission-policy-get-returns-each-statement-member-and-put-replaces-it"
GROUP = "permission-policy"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_REQUIRED_ACTIONS = ["wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:PutFirewallManagerRuleGroups"]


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


def _policy(principal: str, sid: str, actions: list[str]) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": sid, "Effect": "Allow", "Principal": {"AWS": principal}, "Action": actions}
        ],
    }


def _statement(waf, arn: str) -> tuple[str, list]:
    doc = json.loads(_settled(lambda: waf.get_permission_policy(ResourceArn=arn))["Policy"])
    return doc.get("Version"), doc.get("Statement")


def _actions(stmt: dict) -> list[str]:
    got = stmt.get("Action")
    return sorted([got] if isinstance(got, str) else list(got or []))


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPermissionPolicy returns the Version, Sid, Effect, Principal and Action a sharing policy
    set on a rule group, and a second PutPermissionPolicy replaces the first: one policy per group.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_PutPermissionPolicy.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-pp-")
    principal = f"arn:aws:iam::{ctx.account}:root"

    created = waf.create_rule_group(
        Name=name,
        Scope=_SCOPE,
        Capacity=10,
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(_gone(lambda: _delete_rule_group(waf, name, created["Id"])))
    arn = created["ARN"]

    first = _policy(principal, "ShareFirst", _REQUIRED_ACTIONS)
    _settled(lambda: waf.put_permission_policy(ResourceArn=arn, Policy=json.dumps(first)))
    ctx.on_cleanup(_gone(lambda: waf.delete_permission_policy(ResourceArn=arn)))

    version, stmts = _statement(waf, arn)
    assert version == "2012-10-17", f"Version read back as {version!r}"
    assert isinstance(stmts, list) and len(stmts) == 1, f"expected one statement, got {stmts!r}"
    stmt = stmts[0]
    assert stmt.get("Sid") == "ShareFirst", f"Sid read back as {stmt.get('Sid')!r}"
    assert stmt.get("Effect") == "Allow", f"Effect read back as {stmt.get('Effect')!r}"
    assert stmt.get("Principal") == {"AWS": principal}, (
        f"Principal read back as {stmt.get('Principal')!r}, expected the account root it was given"
    )
    assert _actions(stmt) == sorted(_REQUIRED_ACTIONS), f"Action read back as {_actions(stmt)!r}"
    assert "Resource" not in stmt, f"a Resource the policy never set was added: {stmt!r}"

    second_actions = _REQUIRED_ACTIONS + ["wafv2:GetRuleGroup"]
    second = _policy(principal, "ShareSecond", second_actions)
    _settled(lambda: waf.put_permission_policy(ResourceArn=arn, Policy=json.dumps(second)))

    version, stmts = _statement(waf, arn)
    assert version == "2012-10-17", f"Version after the replace read back as {version!r}"
    sids = [s.get("Sid") for s in stmts]
    assert sids == ["ShareSecond"], (
        f"after a second PutPermissionPolicy the statements are {sids!r}; "
        "expected only the second policy's statement"
    )
    assert _actions(stmts[0]) == sorted(second_actions), (
        f"Action after the replace read back as {_actions(stmts[0])!r}, expected {sorted(second_actions)!r}"
    )
    assert stmts[0].get("Principal") == {"AWS": principal}, (
        f"Principal after the replace read back as {stmts[0].get('Principal')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
