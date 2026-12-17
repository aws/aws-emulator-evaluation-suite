"""put-resolver-rule-policy-resource-naming-another-rule-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resolver-rule-policy-resource-naming-another-rule-rejected"
GROUP = "resolver-rule-policy"
SERVICES = ["route53resolver"]

_ACTIONS = [
    "route53resolver:GetResolverRule",
    "route53resolver:AssociateResolverRule",
    "route53resolver:DisassociateResolverRule",
    "route53resolver:ListResolverRules",
    "route53resolver:ListResolverRuleAssociations",
]
_TRACE_MARK = ' Trace Id: "'


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises, minus any trace-id tail."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        text = err.get("Message", "")
        cut = text.find(_TRACE_MARK)
        return err["Code"], (text[:cut] if cut >= 0 else text)
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _document(account: str, resource_arn: str) -> str:
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": [account]},
        "Action": _ACTIONS,
        "Resource": [resource_arn],
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _remove_rule(r53r, rule_id: str) -> None:
    """Delete the rule, then read until it is gone."""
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


def _system_rule(ctx, r53r, label: str) -> tuple[str, str]:
    """A SYSTEM rule of the check's own, with its teardown registered; ``(id, arn)``."""
    name = ctx.unique_name(f"sim2real-rrp-{label}-")[:64]
    rule = r53r.create_resolver_rule(
        CreatorRequestId=ctx.unique_name(f"sim2real-rrp-{label}-req-"),
        Name=name,
        RuleType="SYSTEM",
        DomainName=f"{name.lower()}.example.com",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverRule"]
    ctx.on_cleanup(lambda rid=rule["Id"]: _remove_rule(r53r, rid))
    assert re.fullmatch(r"rslvr-rr-[0-9a-f]+", rule["Id"]), f"rule id reads {rule['Id']!r}"
    arn_form = rf"arn:aws[a-z-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}:resolver-rule/{rule['Id']}"
    assert re.fullmatch(arn_form, rule["Arn"]), f"rule ARN reads {rule['Arn']!r}"
    return rule["Id"], rule["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResolverRulePolicy refuses a statement whose Resource is another rule than Arn names,
    and leaves both rules readable, while the same statement naming the rule itself is accepted.
    """
    r53r = ctx.client("route53resolver")
    own_id, own_arn = _system_rule(ctx, r53r, "own")
    other_id, other_arn = _system_rule(ctx, r53r, "other")

    accepted = r53r.put_resolver_rule_policy(
        Arn=own_arn, ResolverRulePolicy=_document(ctx.account, own_arn)
    )
    assert accepted["ReturnValue"] is True, f"the matching-resource policy was answered {accepted!r}"

    got = _refused(
        lambda: r53r.put_resolver_rule_policy(
            Arn=own_arn, ResolverRulePolicy=_document(ctx.account, other_arn)
        )
    )
    assert got == ("InvalidPolicyDocument", "[RSLVR-00312] Invalid Policy"), (
        f"a policy whose Resource names another rule was answered {got!r}"
    )
    for rid in (own_id, other_id):
        live = r53r.get_resolver_rule(ResolverRuleId=rid)["ResolverRule"]
        assert live["Id"] == rid and live["RuleType"] == "SYSTEM", f"a rule reads {live!r}"

    again = r53r.put_resolver_rule_policy(
        Arn=own_arn, ResolverRulePolicy=_document(ctx.account, own_arn)
    )
    assert again["ReturnValue"] is True, f"the matching-resource policy after the refusal: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
