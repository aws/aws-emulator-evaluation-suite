"""managed-keys-for-custom-keys-holding-ip-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-keys-for-custom-keys-holding-ip-rejected"
GROUP = "rate-based"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
NOT_IP_KEYED = (
    "The rule that you've named doesn't aggregate solely on the IP address or solely on the "
    "forwarded IP address. This call is only available for rate-based rules with an "
    "AggregateKeyType setting of IP or FORWARDED_IP."
)


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _rate_rule(name: str, priority: int, **aggregation) -> dict:
    return {
        "Name": name, "Priority": priority, "Action": {"Block": {}},
        "Statement": {"RateBasedStatement": {"Limit": 100, **aggregation}},
        "VisibilityConfig": _visibility(name.replace("-", "")),
    }


def _remove(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with its current token; only its absence counts as already gone."""
    for attempt in range(6):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFOptimisticLockException", "WAFUnavailableEntityException") \
                    or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _keys(waf, name: str, acl_id: str, rule: str):
    """Managed keys of ``rule``, waiting out a web ACL WAF does not resolve yet (bounded)."""
    for attempt in range(8):
        try:
            return waf.get_rate_based_statement_managed_keys(
                Scope=SCOPE, WebACLName=name, WebACLId=acl_id, RuleName=rule
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Managed keys are served for rate-based rules keyed on IP or FORWARDED_IP, and refused with
    WAFUnsupportedAggregateKeyTypeException for a CUSTOM_KEYS rule even when the IP is one of its keys.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/listing-managed-ips.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-behav-wafkeys-")
    rules = [
        _rate_rule("by-ip", 0, AggregateKeyType="IP"),
        _rate_rule("by-forwarded-ip", 1, AggregateKeyType="FORWARDED_IP",
                   ForwardedIPConfig={"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH"}),
        _rate_rule("by-custom-ip", 2, AggregateKeyType="CUSTOM_KEYS", CustomKeys=[{"IP": {}}, {"HTTPMethod": {}}]),
    ]
    acl_id = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig=_visibility(name.replace("-", "")[:120]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _remove(waf, name, acl_id))

    stored = {r["Name"]: r["Statement"]["RateBasedStatement"]
              for r in waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["WebACL"]["Rules"]}
    assert stored["by-custom-ip"].get("CustomKeys") == [{"IP": {}}, {"HTTPMethod": {}}], (
        f"the custom-keys rule stored {stored['by-custom-ip']!r}"
    )

    for rule in ("by-ip", "by-forwarded-ip"):
        keys = _keys(waf, name, acl_id, rule)
        assert keys["ManagedKeysIPV4"]["IPAddressVersion"] == "IPV4", f"{rule}: {keys!r}"
        assert keys["ManagedKeysIPV4"]["Addresses"] == [], f"{rule} limits addresses: {keys!r}"
        assert keys["ManagedKeysIPV6"]["IPAddressVersion"] == "IPV6", f"{rule}: {keys!r}"
        assert keys["ManagedKeysIPV6"]["Addresses"] == [], f"{rule} limits addresses: {keys!r}"

    refused = _refusal(lambda: _keys(waf, name, acl_id, "by-custom-ip"))
    assert refused == ("WAFUnsupportedAggregateKeyTypeException", NOT_IP_KEYED), (
        f"managed keys for a CUSTOM_KEYS rule that includes the IP key answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
