"""dsw-update-duplicate-rule-priority-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-update-duplicate-rule-priority-rejected"
GROUP = "dsw-webacl-update"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWebACL that introduces two rules sharing one Priority is rejected with
    WAFInvalidParameterException, leaving the stored Rules and LockToken unchanged; the
    same update with distinct priorities then succeeds and rotates the LockToken.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _create_acl(ctx, waf, name, [_rate_rule(), _geo_rule("GeoCount", 2, "US")])
    acl, token = _get(waf, name, summary["Id"])
    assert [r["Priority"] for r in acl["Rules"]] == [1, 2], f"the initial create stored {acl['Rules']!r}"

    def _update(lock_token: str, rules: list) -> dict:
        return waf.update_web_acl(
            Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=lock_token,
            DefaultAction={"Allow": {}}, VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=rules)

    clash = [_rate_rule(), _geo_rule("GeoCount", _ESTATE_RULE_PRIORITY, "US")]
    code, message = _error_detail(lambda: _update(token, clash))
    assert code == "WAFInvalidParameterException", f"the duplicate-priority update answered {code!r}"
    assert message == (
        "Error reason: You have a duplicate priority. Priorities must be unique., "
        f"field: RULE, parameter: {_ESTATE_RULE_PRIORITY}"
    ), f"the duplicate-priority update answered message {message!r}"

    acl, current = _get(waf, name, summary["Id"])
    assert [r["Priority"] for r in acl["Rules"]] == [1, 2], (
        f"the rejected update changed the stored priorities to {[r['Priority'] for r in acl['Rules']]!r}"
    )
    assert current == token, f"the rejected update moved the LockToken {token!r} -> {current!r}"

    fixed = [_rate_rule(), _geo_rule("GeoCount", 5, "US")]
    fresh = _update(token, fixed)["NextLockToken"]
    acl, current = _get(waf, name, summary["Id"])
    assert [r["Priority"] for r in acl["Rules"]] == [1, 5], f"the corrected update stored {acl['Rules']!r}"
    assert current == fresh, f"the corrected update's LockToken {fresh!r} did not match the stored {current!r}"


_SCOPE = "REGIONAL"
_ESTATE_ACL_METRIC = "WebACLMetric"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _rate_rule(name: str = _ESTATE_RULE_NAME, priority: int = _ESTATE_RULE_PRIORITY,
               limit: int = _ESTATE_RULE_LIMIT, **statement_extra) -> dict:
    statement = {"Limit": limit, "AggregateKeyType": "IP"}
    statement.update(statement_extra)
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"RateBasedStatement": statement},
        "Action": {"Block": {}},
        "VisibilityConfig": _visibility(name),
    }


def _geo_rule(name: str, priority: int, country: str) -> dict:
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"GeoMatchStatement": {"CountryCodes": [country]}},
        "Action": {"Count": {}},
        "VisibilityConfig": _visibility(name),
    }


def _create_acl(ctx, waf, name: str, rules: list, default=None, **extra) -> dict:
    """CreateWebACL in REGIONAL scope; the delete is registered before anything else can fail."""
    summary = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction=default if default is not None else {"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC),
        Rules=rules,
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"]))
    return summary


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock, never a sleep-and-hope."""
    from botocore.exceptions import ClientError

    for _ in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"WebACL {name} ({acl_id}) kept losing the lock race; not deleted")


def _error_detail(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
