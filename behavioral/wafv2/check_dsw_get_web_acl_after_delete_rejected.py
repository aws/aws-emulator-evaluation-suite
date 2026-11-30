"""dsw-get-web-acl-after-delete-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-get-web-acl-after-delete-rejected"
GROUP = "dsw-webacl-delete"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a WebACL rejects a later GetWebACL, ListTagsForResource and a repeat DeleteWebACL on
    it with WAFNonexistentItemException (exact code and message) and drops it from ListWebACLs,
    while a sibling WebACL left in place still resolves and still lists.
    """
    waf = ctx.client("wafv2")
    prefix = ctx.unique_name("sim2real-dsw-")
    gone = _estate_acl(ctx, waf, f"{prefix}-gone")
    kept = _estate_acl(ctx, waf, f"{prefix}-kept")
    _, token = _get(waf, gone["Name"], gone["Id"])
    waf.delete_web_acl(Name=gone["Name"], Scope=_SCOPE, Id=gone["Id"], LockToken=token)

    got = _error(lambda: waf.get_web_acl(Name=gone["Name"], Scope=_SCOPE, Id=gone["Id"]))
    assert got == (_NONEXISTENT, _NONEXISTENT_MESSAGE), f"GetWebACL after delete answered {got!r}"
    got = _error(lambda: waf.list_tags_for_resource(ResourceARN=gone["ARN"]))
    assert got == (_NONEXISTENT, _NONEXISTENT_MESSAGE), (
        f"ListTagsForResource after delete answered {got!r}"
    )
    got = _error(lambda: waf.delete_web_acl(
        Name=gone["Name"], Scope=_SCOPE, Id=gone["Id"], LockToken=token))
    assert got == (_NONEXISTENT, _NONEXISTENT_MESSAGE), f"a second DeleteWebACL answered {got!r}"
    assert _names_listed(waf, prefix) == [kept["Name"]], (
        f"ListWebACLs shows {_names_listed(waf, prefix)!r} after the delete"
    )
    acl, _ = _get(waf, kept["Name"], kept["Id"])
    assert acl["Id"] == kept["Id"], f"the sibling WebACL no longer resolves: {acl!r}"


_SCOPE = "REGIONAL"
_NONEXISTENT = "WAFNonexistentItemException"
#: WAFNonexistentItemException's message for a resource that does not exist.
_NONEXISTENT_MESSAGE = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."

#: The WebACL the estate declares: default Allow, one rate-based rule blocking an IP above 2000
#: requests per window.
_ESTATE_DESCRIPTION = "Web ACL with basic security rules"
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


def _estate_acl(ctx, waf, name: str) -> dict:
    """The estate's WebACL: the rate rule, default Allow, a check-owned name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION,
                        Tags=[{"Key": "sim2real", "Value": "dsw-webacl-delete"}])


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock, then raise."""
    from botocore.exceptions import ClientError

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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated since the account may hold many."""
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
