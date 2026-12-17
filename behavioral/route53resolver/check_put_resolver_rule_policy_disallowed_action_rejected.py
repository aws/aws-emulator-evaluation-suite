"""put-resolver-rule-policy-disallowed-action-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resolver-rule-policy-disallowed-action-rejected"
GROUP = "resolver-rule"
SERVICES = ["route53resolver"]

_TRACE = ' Trace Id: "'
_SHAREABLE = [
    "route53resolver:GetResolverRule",
    "route53resolver:AssociateResolverRule",
    "route53resolver:DisassociateResolverRule",
    "route53resolver:ListResolverRules",
    "route53resolver:ListResolverRuleAssociations",
]


def _refusal(fn) -> tuple[str, str]:
    """(code, message without its per-request trace suffix) of the refusal; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "")
        if _TRACE in message:
            message = message[: message.index(_TRACE)]
        return err["Code"], message
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_rule(r53r, rule_id: str) -> None:
    """Delete the rule and wait until a read no longer finds it."""
    try:
        r53r.delete_resolver_rule(ResolverRuleId=rule_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            r53r.get_resolver_rule(ResolverRuleId=rule_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted resolver rule was still readable after 120 s")
        time.sleep(2)


def _policy(account: str, rule_arn: str, actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": [account]},
            "Action": actions,
            "Resource": [rule_arn],
        }],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResolverRulePolicy refuses a statement granting an action outside the five shareable
    rule actions with InvalidPolicyDocument and leaves the stored policy as it was, while the same
    statement with only those is accepted.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-rrp-")
    rule = r53r.create_resolver_rule(
        CreatorRequestId=ctx.unique_name("sim2real-rrp-req-"),
        Name=name,
        RuleType="SYSTEM",
        DomainName=f"{name}.example.com",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverRule"]
    rule_id, rule_arn = rule["Id"], rule["Arn"]
    ctx.on_cleanup(lambda r=rule_id: _delete_rule(r53r, r))
    assert re.fullmatch(r"rslvr-rr-[0-9a-f]+", rule_id), f"CreateResolverRule returned an Id shaped {rule_id[:9]!r}..."
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:route53resolver:[a-z0-9-]+:{ctx.account}:resolver-rule/{rule_id}", rule_arn
    ), "CreateResolverRule returned an Arn that is not this account's resolver-rule ARN for its Id"

    allowed = r53r.put_resolver_rule_policy(
        Arn=rule_arn, ResolverRulePolicy=_policy(ctx.account, rule_arn, _SHAREABLE)
    )
    assert allowed["ReturnValue"] is True, f"the shareable-actions policy was answered {allowed!r}"
    before = r53r.get_resolver_rule_policy(Arn=rule_arn)["ResolverRulePolicy"]

    widened = _policy(ctx.account, rule_arn, _SHAREABLE + ["route53resolver:DeleteResolverRule"])
    got = _refusal(lambda: r53r.put_resolver_rule_policy(Arn=rule_arn, ResolverRulePolicy=widened))
    assert got == ("InvalidPolicyDocument", "[RSLVR-00312] Invalid Policy"), (
        f"a policy granting DeleteResolverRule was answered {got!r}"
    )

    stored = r53r.get_resolver_rule_policy(Arn=rule_arn)["ResolverRulePolicy"]
    assert stored == before, f"the refused write changed the stored policy from {before!r} to {stored!r}"
    live = r53r.get_resolver_rule(ResolverRuleId=rule_id)["ResolverRule"]
    assert live["Id"] == rule_id and live["RuleType"] == "SYSTEM", f"the rule reads {live!r}"

    again = r53r.put_resolver_rule_policy(
        Arn=rule_arn, ResolverRulePolicy=_policy(ctx.account, rule_arn, _SHAREABLE)
    )
    assert again["ReturnValue"] is True, f"the shareable-actions policy was answered {again!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
