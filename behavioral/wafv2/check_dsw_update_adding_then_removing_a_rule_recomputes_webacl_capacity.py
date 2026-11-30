"""dsw-update-adding-then-removing-a-rule-recomputes-webacl-capacity."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dsw-update-adding-then-removing-a-rule-recomputes-webacl-capacity"
GROUP = "dsw-webacl-config"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A WebACL's stored Capacity follows its rule list across UpdateWebACL: adding a rule raises it
    to CheckCapacity of the new list, and removing that rule brings it back to the original value.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    base = [_rate_rule("RateLimitRule", 1, 2000)]
    grown = base + [_byte_rule("AdminPathRule", 0, "/admin")]

    expected_base = waf.check_capacity(Scope=_SCOPE, Rules=base)["Capacity"]
    expected_grown = waf.check_capacity(Scope=_SCOPE, Rules=grown)["Capacity"]
    assert expected_grown > expected_base, (
        f"CheckCapacity must price the added rule, got {expected_base} then {expected_grown}"
    )

    acl_id = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        VisibilityConfig=_visibility("WebACLMetric"), Rules=base,
        Tags=[{"Key": "sim2real", "Value": "dsw"}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, acl_id))

    acl, token = _get(waf, name, acl_id)
    assert acl["Capacity"] == expected_base, (
        f"the created WebACL must cost {expected_base} WCUs, GetWebACL reports {acl['Capacity']}"
    )

    token = _update(waf, name, acl_id, token, grown)
    acl, read_token = _get(waf, name, acl_id)
    assert read_token == token, f"GetWebACL must report the update's NextLockToken {token!r}"
    assert sorted(r["Name"] for r in acl["Rules"]) == ["AdminPathRule", "RateLimitRule"], (
        f"the update must store both rules, got {[r['Name'] for r in acl['Rules']]!r}"
    )
    assert acl["Capacity"] == expected_grown, (
        f"after adding a rule the WebACL must cost {expected_grown} WCUs, GetWebACL reports "
        f"{acl['Capacity']}"
    )

    _update(waf, name, acl_id, read_token, base)
    acl, _ = _get(waf, name, acl_id)
    assert [r["Name"] for r in acl["Rules"]] == ["RateLimitRule"], (
        f"the second update must leave only the rate rule, got {[r['Name'] for r in acl['Rules']]!r}"
    )
    assert acl["Capacity"] == expected_base, (
        f"after removing the rule the WebACL must cost {expected_base} WCUs again, GetWebACL "
        f"reports {acl['Capacity']}"
    )


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _rate_rule(name: str, priority: int, limit: int) -> dict:
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"RateBasedStatement": {"Limit": limit, "AggregateKeyType": "IP"}},
        "Action": {"Block": {}},
        "VisibilityConfig": _visibility(name),
    }


def _byte_rule(name: str, priority: int, needle: str) -> dict:
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"ByteMatchStatement": {
            "SearchString": needle.encode(),
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
            "PositionalConstraint": "STARTS_WITH",
        }},
        "Action": {"Block": {}},
        "VisibilityConfig": _visibility(name),
    }


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _update(waf, name: str, acl_id: str, token: str, rules: list) -> str:
    """UpdateWebACL with the given token; a just-created WebACL may briefly be unavailable."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return waf.update_web_acl(
                Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token,
                DefaultAction={"Allow": {}}, VisibilityConfig=_visibility("WebACLMetric"),
                Rules=rules,
            )["NextLockToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(3)


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; retries only the optimistic-lock race, raises otherwise."""
    for attempt in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
