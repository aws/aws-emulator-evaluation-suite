"""nested-custom-keys-rate-rule-managed-keys-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nested-custom-keys-rate-rule-managed-keys-rejected"
GROUP = "rate-based-rules"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
REFERENCE = "limits-from-group"
SOLO_IP = "per-source-address"
COMPOSITE = "per-address-and-path"
NOT_IP_ONLY = (
    "The rule that you've named doesn't aggregate solely on the IP address or solely on the "
    "forwarded IP address. This call is only available for rate-based rules with an "
    "AggregateKeyType setting of IP or FORWARDED_IP."
)
# Fresh rule groups and web ACLs answer WAFUnavailableEntityException until they resolve.
_SETTLING = ("WAFUnavailableEntityException", "WAFAssociatedItemException")


def _settled(fn, attempts: int = 8):
    """``fn()``, retried with backoff while the entity it names is still settling."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without an answer")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _metrics(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": name}


def _limit_rule(name: str, priority: int, keys: dict) -> dict:
    return {
        "Name": name, "Priority": priority, "Action": {"Count": {}},
        "Statement": {"RateBasedStatement": {"Limit": 1000, "EvaluationWindowSec": 300, **keys}},
        "VisibilityConfig": _metrics(name),
    }


ADDRESS_ONLY = {"AggregateKeyType": "IP"}
ADDRESS_AND_PATH = {
    "AggregateKeyType": "CUSTOM_KEYS",
    "CustomKeys": [
        {"IP": {}},
        {"UriPath": {"TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
    ],
}


def _empty_keys(answer: dict, label: str) -> None:
    v4, v6 = answer["ManagedKeysIPV4"], answer["ManagedKeysIPV6"]
    assert (v4["IPAddressVersion"], v4["Addresses"]) == ("IPV4", []), (
        f"{label}: IPv4 managed keys of a rule no request reached were {v4!r}"
    )
    assert (v6["IPAddressVersion"], v6["Addresses"]) == ("IPV6", []), (
        f"{label}: IPv6 managed keys of a rule no request reached were {v6!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rate-based rule inside a referenced rule group reports managed keys only while it keys on
    the IP address alone: a CUSTOM_KEYS sibling that includes IP is refused until it is re-keyed.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/listing-managed-ips.html
    """
    waf = ctx.client("wafv2")
    group_name = ctx.unique_name("sim2real-nestkeys-rg-")
    acl_name = ctx.unique_name("sim2real-nestkeys-acl-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group = _settled(lambda: waf.create_rule_group(
        Name=group_name, Scope=SCOPE, Capacity=100, VisibilityConfig=_metrics(group_name),
        Rules=[_limit_rule(SOLO_IP, 0, ADDRESS_ONLY), _limit_rule(COMPOSITE, 1, ADDRESS_AND_PATH)],
        Tags=tag,
    ))["Summary"]
    group_id, group_arn = group["Id"], group["ARN"]

    def _drop_group() -> None:
        token = waf.get_rule_group(Name=group_name, Scope=SCOPE, Id=group_id)["LockToken"]
        _settled(lambda: waf.delete_rule_group(
            Name=group_name, Scope=SCOPE, Id=group_id, LockToken=token))

    ctx.on_cleanup(_teardown(_drop_group, "WAFNonexistentItemException"))
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/rulegroup/"
        rf"{re.escape(group_name)}/{re.escape(group_id)}", group_arn), (
        f"the rule group ARN has an unexpected form: {group_arn!r}"
    )

    reference_rule = {
        "Name": REFERENCE, "Priority": 0, "OverrideAction": {"None": {}},
        "Statement": {"RuleGroupReferenceStatement": {"ARN": group_arn}},
        "VisibilityConfig": _metrics(REFERENCE),
    }
    acl = _settled(lambda: waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[reference_rule],
        VisibilityConfig=_metrics(acl_name), Tags=tag,
    ))["Summary"]
    acl_id = acl["Id"]

    def _drop_acl() -> None:
        token = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)["LockToken"]
        _settled(lambda: waf.delete_web_acl(
            Name=acl_name, Scope=SCOPE, Id=acl_id, LockToken=token))

    ctx.on_cleanup(_teardown(_drop_acl, "WAFNonexistentItemException"))

    def keys_of(rule: str) -> dict:
        return waf.get_rate_based_statement_managed_keys(
            Scope=SCOPE, WebACLName=acl_name, WebACLId=acl_id,
            RuleGroupRuleName=REFERENCE, RuleName=rule)

    _empty_keys(_settled(lambda: keys_of(SOLO_IP)), SOLO_IP)

    refusal = _refused(lambda: _settled(lambda: keys_of(COMPOSITE)))
    assert refusal == ("WAFUnsupportedAggregateKeyTypeException", NOT_IP_ONLY), (
        f"the nested CUSTOM_KEYS rule answered {refusal!r}"
    )

    stored = waf.get_rule_group(Name=group_name, Scope=SCOPE, Id=group_id)
    by_name = {r["Name"]: r["Statement"]["RateBasedStatement"] for r in stored["RuleGroup"]["Rules"]}
    composite = by_name[COMPOSITE]
    assert (composite["AggregateKeyType"], composite["CustomKeys"]) == (
        "CUSTOM_KEYS", ADDRESS_AND_PATH["CustomKeys"]), (
        f"the refused rule reads back from its rule group as {composite!r}"
    )

    # Re-key the refused rule on the address alone; the identical nested read then answers.
    _settled(lambda: waf.update_rule_group(
        Name=group_name, Scope=SCOPE, Id=group_id, LockToken=stored["LockToken"],
        VisibilityConfig=_metrics(group_name),
        Rules=[_limit_rule(SOLO_IP, 0, ADDRESS_ONLY), _limit_rule(COMPOSITE, 1, ADDRESS_ONLY)],
    ))
    answer = None
    for attempt in range(10):
        try:
            answer = _settled(lambda: keys_of(COMPOSITE))
            break
        except ClientError as exc:
            # The update reaches the managed-keys read after it returns.
            if (exc.response["Error"]["Code"] != "WAFUnsupportedAggregateKeyTypeException"
                    or attempt == 9):
                raise
        time.sleep(2.0)
    assert answer is not None, "the re-keyed nested rule never answered its managed keys"
    _empty_keys(answer, COMPOSITE)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
