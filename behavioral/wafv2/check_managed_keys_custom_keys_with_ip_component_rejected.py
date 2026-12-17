"""managed-keys-custom-keys-with-ip-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-keys-custom-keys-with-ip-component-rejected"
GROUP = "rate-based-rules"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_FORWARDED_RULE = "keyed-forwarded-ip"
_COMPOSITE_RULE = "keyed-ip-and-method"
_NOT_SOLELY_IP = (
    "The rule that you've named doesn't aggregate solely on the IP address or solely on "
    "the forwarded IP address. This call is only available for rate-based rules with an "
    "AggregateKeyType setting of IP or FORWARDED_IP."
)
_MISSING = "AWS WAF couldn\u2019t perform the operation because your resource doesn\u2019t exist."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _until_refused(fn, budget_s=60.0):
    """Poll ``fn`` until it is refused (a delete settling); the refusal is returned."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered {budget_s}s after the delete")
        time.sleep(2)


def _vis(metric):
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _rate_rule(name, priority, statement):
    return {
        "Name": name,
        "Priority": priority,
        "Action": {"Block": {}},
        "Statement": {"RateBasedStatement": {"Limit": 500, **statement}},
        "VisibilityConfig": _vis(name),
    }


def _drop_acl(wafv2, name, acl_id):
    try:
        token = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        wafv2.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rate-based rule keyed on CUSTOM_KEYS has no managed keys list even when an IP key is one
    of its keys (WAFUnsupportedAggregateKeyTypeException), while a FORWARDED_IP rule has one.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/listing-managed-ips.html
    """
    wafv2 = ctx.client("wafv2")
    acl_name = ctx.unique_name("sim2real-mkeys-")
    rules = [
        _rate_rule(_FORWARDED_RULE, 0, {
            "AggregateKeyType": "FORWARDED_IP",
            "ForwardedIPConfig": {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH"},
        }),
        _rate_rule(_COMPOSITE_RULE, 1, {
            "AggregateKeyType": "CUSTOM_KEYS",
            "CustomKeys": [{"IP": {}}, {"HTTPMethod": {}}],
        }),
    ]
    summary = wafv2.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig=_vis(acl_name), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda: _drop_acl(wafv2, acl_name, acl_id))

    stored = wafv2.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id)["WebACL"]["Rules"]
    kinds = {r["Name"]: r["Statement"]["RateBasedStatement"]["AggregateKeyType"] for r in stored}
    assert kinds == {_FORWARDED_RULE: "FORWARDED_IP", _COMPOSITE_RULE: "CUSTOM_KEYS"}, (
        f"stored aggregate key types were {kinds!r}"
    )

    control = wafv2.get_rate_based_statement_managed_keys(
        Scope=_SCOPE, WebACLName=acl_name, WebACLId=acl_id, RuleName=_FORWARDED_RULE
    )
    v4, v6 = control.get("ManagedKeysIPV4"), control.get("ManagedKeysIPV6")
    assert v4 is not None and v4.get("IPAddressVersion") == "IPV4", f"IPv4 managed keys: {v4!r}"
    assert v6 is not None and v6.get("IPAddressVersion") == "IPV6", f"IPv6 managed keys: {v6!r}"
    assert v4.get("Addresses") == [] and v6.get("Addresses") == [], (
        f"a rule that has seen no requests rate limits nothing, got {v4!r} and {v6!r}"
    )

    got = _refusal(lambda: wafv2.get_rate_based_statement_managed_keys(
        Scope=_SCOPE, WebACLName=acl_name, WebACLId=acl_id, RuleName=_COMPOSITE_RULE
    ))
    assert got == ("WAFUnsupportedAggregateKeyTypeException", _NOT_SOLELY_IP), (
        f"managed keys of a CUSTOM_KEYS rule with an IP key answered {got!r}"
    )

    _drop_acl(wafv2, acl_name, acl_id)
    gone = _until_refused(lambda: wafv2.get_rate_based_statement_managed_keys(
        Scope=_SCOPE, WebACLName=acl_name, WebACLId=acl_id, RuleName=_FORWARDED_RULE
    ))
    assert gone == ("WAFNonexistentItemException", _MISSING), (
        f"managed keys of a deleted web ACL answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
