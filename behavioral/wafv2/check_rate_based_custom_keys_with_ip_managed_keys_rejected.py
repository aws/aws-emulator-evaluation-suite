"""rate-based-custom-keys-with-ip-managed-keys-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rate-based-custom-keys-with-ip-managed-keys-rejected"
GROUP = "rate-based-rules"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# A just-created web ACL can answer WAFUnavailableEntityException until it resolves, and
# writes are paced at one request per second per account.
_PACED = ("WAFUnavailableEntityException", "ThrottlingException")
UNSUPPORTED_MESSAGE = (
    "The rule that you've named doesn't aggregate solely on the IP address or solely on the "
    "forwarded IP address. This call is only available for rate-based rules with an "
    "AggregateKeyType setting of IP or FORWARDED_IP."
)


def _paced(fn):
    """Run ``fn``, waiting out entity resolution and write pacing a bounded number of times."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PACED or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is a failure of the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the managed-keys read was expected to be refused, yet returned {got!r}")


def _until_answered(fn, attempts: int = 10):
    """``fn()`` once the update has reached the managed-keys read, polled a bounded number of times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "WAFUnsupportedAggregateKeyTypeException" or attempt == attempts - 1:
                raise
        time.sleep(2.0)
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _rate_rule(rule_name: str, priority: int, aggregation: dict) -> dict:
    statement = {"Limit": 500, "EvaluationWindowSec": 300, **aggregation}
    return {"Name": rule_name, "Priority": priority, "Action": {"Count": {}},
            "Statement": {"RateBasedStatement": statement},
            "VisibilityConfig": _visibility(rule_name)}


BY_IP = {"AggregateKeyType": "IP"}
BY_FORWARDED_IP = {
    "AggregateKeyType": "FORWARDED_IP",
    "ForwardedIPConfig": {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH"},
}
BY_IP_AND_METHOD = {
    "AggregateKeyType": "CUSTOM_KEYS",
    "CustomKeys": [{"IP": {}}, {"HTTPMethod": {}}],
}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetRateBasedStatementManagedKeys answers for IP and FORWARDED_IP rules but refuses a
    CUSTOM_KEYS rule with WAFUnsupportedAggregateKeyTypeException even when IP is one of its keys.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/listing-managed-ips.html
    """
    waf = ctx.client("wafv2")
    acl = ctx.unique_name("sim2real-ratekeys-")
    rules = [
        _rate_rule("by-ip", 0, BY_IP),
        _rate_rule("by-forwarded-ip", 1, BY_FORWARDED_IP),
        _rate_rule("by-ip-and-method", 2, BY_IP_AND_METHOD),
    ]
    summary = _paced(lambda: waf.create_web_acl(
        Name=acl, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=rules,
        VisibilityConfig=_visibility(acl), Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["Summary"]
    acl_id = summary["Id"]

    def _delete() -> None:
        token = waf.get_web_acl(Name=acl, Scope=SCOPE, Id=acl_id)["LockToken"]
        _paced(lambda: waf.delete_web_acl(Name=acl, Scope=SCOPE, Id=acl_id, LockToken=token))

    ctx.on_cleanup(_teardown(_delete, "WAFNonexistentItemException"))

    def keys(rule_name: str) -> dict:
        return waf.get_rate_based_statement_managed_keys(
            Scope=SCOPE, WebACLName=acl, WebACLId=acl_id, RuleName=rule_name)

    for rule_name in ("by-ip", "by-forwarded-ip"):
        answer = _paced(lambda r=rule_name: keys(r))
        v4 = answer["ManagedKeysIPV4"]
        v6 = answer["ManagedKeysIPV6"]
        assert (v4["IPAddressVersion"], v4["Addresses"]) == ("IPV4", []), (
            f"{rule_name}: an unvisited rule's IPv4 managed keys were {v4!r}"
        )
        assert (v6["IPAddressVersion"], v6["Addresses"]) == ("IPV6", []), (
            f"{rule_name}: an unvisited rule's IPv6 managed keys were {v6!r}"
        )

    code, message = _refusal(lambda: _paced(lambda: keys("by-ip-and-method")))
    assert (code, message) == ("WAFUnsupportedAggregateKeyTypeException", UNSUPPORTED_MESSAGE), (
        f"the CUSTOM_KEYS rule answered {(code, message)!r}"
    )

    stored = waf.get_web_acl(Name=acl, Scope=SCOPE, Id=acl_id)
    by_name = {r["Name"]: r["Statement"]["RateBasedStatement"] for r in stored["WebACL"]["Rules"]}
    custom = by_name["by-ip-and-method"]
    assert (custom["AggregateKeyType"], custom["CustomKeys"]) == (
        "CUSTOM_KEYS", BY_IP_AND_METHOD["CustomKeys"]), (
        f"the stored CUSTOM_KEYS rule reads back as {custom!r}"
    )

    # Re-key the same rule on the IP address alone: the identical read then answers.
    rekeyed = [r if r["Name"] != "by-ip-and-method" else _rate_rule("by-ip-and-method", 2, BY_IP)
               for r in rules]
    token = stored["LockToken"]
    _paced(lambda: waf.update_web_acl(
        Name=acl, Scope=SCOPE, Id=acl_id, DefaultAction={"Allow": {}}, Rules=rekeyed,
        VisibilityConfig=_visibility(acl), LockToken=token))
    answer = _until_answered(lambda: _paced(lambda: keys("by-ip-and-method")))
    v4 = answer["ManagedKeysIPV4"]
    v6 = answer["ManagedKeysIPV6"]
    assert (v4["IPAddressVersion"], v4["Addresses"]) == ("IPV4", []), (
        f"the re-keyed rule's IPv4 managed keys were {v4!r}"
    )
    assert (v6["IPAddressVersion"], v6["Addresses"]) == ("IPV6", []), (
        f"the re-keyed rule's IPv6 managed keys were {v6!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
