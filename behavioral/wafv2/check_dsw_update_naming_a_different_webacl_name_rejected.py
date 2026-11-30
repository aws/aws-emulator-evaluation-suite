"""dsw-update-naming-a-different-webacl-name-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-update-naming-a-different-webacl-name-rejected"
GROUP = "dsw-webacl-update"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWebACL with the right Id and a current LockToken but a different Name is rejected with
    WAFNonexistentItemException and its exact message, since Name is part of a WebACL's identity;
    the stored name and rules are unchanged, and the same update under the real name succeeds."""
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)
    _, token = _get(waf, name, summary["Id"])

    def _update(as_name: str, limit: int):
        return waf.update_web_acl(
            Name=as_name, Scope=_SCOPE, Id=summary["Id"], LockToken=token,
            DefaultAction={"Allow": {}}, VisibilityConfig=_visibility(_ESTATE_ACL_METRIC),
            Rules=[_rate_rule(limit=limit)], Description=_ESTATE_DESCRIPTION)

    code, message = _error(lambda: _update(f"{name}-renamed", 4000))
    assert code == "WAFNonexistentItemException", f"the renaming update answered {code!r}"
    assert message == _NONEXISTENT_MESSAGE, f"the renaming update said {message!r}"
    assert _names_listed(waf, name) == [name], f"ListWebACLs shows {_names_listed(waf, name)!r}"
    acl, after = _get(waf, name, summary["Id"])
    assert acl["Rules"][0]["Statement"]["RateBasedStatement"]["Limit"] == _ESTATE_RULE_LIMIT, (
        f"the rejected update changed the rule: {acl['Rules']!r}"
    )
    assert after == token, f"the rejected update moved the LockToken {token!r} -> {after!r}"

    _update(name, 4000)  # positive control
    acl, _ = _get(waf, name, summary["Id"])
    assert acl["Rules"][0]["Statement"]["RateBasedStatement"]["Limit"] == 4000, (
        f"the correctly named update did not apply: {acl['Rules']!r}"
    )


_SCOPE = "REGIONAL"

#: The WebACL the estate declares: default Allow, one rate-based rule blocking an IP above 2000
#: requests per window.
_ESTATE_DESCRIPTION = "Web ACL with basic security rules"
_ESTATE_ACL_METRIC = "WebACLMetric"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000

#: WAFNonexistentItemException's message for a web ACL that does not exist.
_NONEXISTENT_MESSAGE = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"]))
    return summary


def _estate_acl(ctx, waf, name: str) -> dict:
    """The estate's WebACL: the rate rule, default Allow, a check-owned name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION)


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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated across every page."""
    names: list[str] = []
    kwargs = {"Scope": _SCOPE, "Limit": 100}
    while True:
        resp = waf.list_web_acls(**kwargs)
        names.extend(a["Name"] for a in resp.get("WebACLs") or [] if a["Name"].startswith(prefix))
        marker = resp.get("NextMarker")
        if not marker:
            return sorted(names)
        kwargs["NextMarker"] = marker


def _summaries(waf) -> list[dict]:
    out: list[dict] = []
    kwargs = {"Scope": _SCOPE, "Limit": 100}
    while True:
        resp = waf.list_web_acls(**kwargs)
        out.extend(resp.get("WebACLs") or [])
        marker = resp.get("NextMarker")
        if not marker:
            return out
        kwargs["NextMarker"] = marker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
