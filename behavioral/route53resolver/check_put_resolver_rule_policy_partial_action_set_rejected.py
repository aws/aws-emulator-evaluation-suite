"""put-resolver-rule-policy-partial-action-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resolver-rule-policy-partial-action-set-rejected"
GROUP = "resolver-rule-policy"
SERVICES = ["route53resolver"]

_FULL_SET = (
    "route53resolver:GetResolverRule",
    "route53resolver:AssociateResolverRule",
    "route53resolver:DisassociateResolverRule",
    "route53resolver:ListResolverRules",
    "route53resolver:ListResolverRuleAssociations",
)
_TRACE_MARK = ' Trace Id: "'


def _refusal_of(call) -> tuple[str, str]:
    """``(code, message)`` the refused ``call`` raised, any trace-id tail dropped; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        text = err.get("Message", "")
        cut = text.find(_TRACE_MARK)
        return err["Code"], (text[:cut] if cut >= 0 else text)
    raise AssertionError(f"the partial-action policy was accepted, answering {answer!r}")


def _grant(account: str, rule_arn: str, actions) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": [account]},
            "Action": list(actions),
            "Resource": [rule_arn],
        }],
    })


def _delete_and_confirm(r53r, rule_id: str) -> None:
    """Delete the rule, then read until GetResolverRule answers not-found."""
    try:
        r53r.delete_resolver_rule(ResolverRuleId=rule_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + 90
    while True:
        try:
            r53r.get_resolver_rule(ResolverRuleId=rule_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError("the deleted rule still read back after 90 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResolverRulePolicy refuses a statement that grants only some of the five shareable rule
    actions with InvalidPolicyDocument, while the same statement granting all five is accepted.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-rrp-part-")[:64]
    rule = r53r.create_resolver_rule(
        CreatorRequestId=ctx.unique_name("sim2real-rrp-part-req-"),
        Name=name,
        RuleType="SYSTEM",
        DomainName=f"{name.lower()}.example.com",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverRule"]
    rule_id, rule_arn = rule["Id"], rule["Arn"]
    ctx.on_cleanup(lambda rid=rule_id: _delete_and_confirm(r53r, rid))
    assert re.fullmatch(r"rslvr-rr-[0-9a-f]+", rule_id), f"rule id reads {rule_id!r}"
    arn_form = rf"arn:aws[a-z-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}:resolver-rule/{rule_id}"
    assert re.fullmatch(arn_form, rule_arn), f"rule ARN reads {rule_arn!r}"

    full = r53r.put_resolver_rule_policy(Arn=rule_arn, ResolverRulePolicy=_grant(ctx.account, rule_arn, _FULL_SET))
    assert full["ReturnValue"] is True, f"the five-action policy was answered {full!r}"

    subsets = {
        "without the last action": _FULL_SET[:4],
        "without the first action": _FULL_SET[1:],
        "with only the first action": _FULL_SET[:1],
    }
    for label, partial in subsets.items():
        got = _refusal_of(
            lambda acts=partial: r53r.put_resolver_rule_policy(
                Arn=rule_arn, ResolverRulePolicy=_grant(ctx.account, rule_arn, acts)
            )
        )
        assert got == ("InvalidPolicyDocument", "[RSLVR-00312] Invalid Policy"), (
            f"a policy {label} of the {len(_FULL_SET)} shareable actions was answered {got!r}"
        )

    again = r53r.put_resolver_rule_policy(Arn=rule_arn, ResolverRulePolicy=_grant(ctx.account, rule_arn, _FULL_SET))
    assert again["ReturnValue"] is True, f"the five-action policy after the refusal was answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
