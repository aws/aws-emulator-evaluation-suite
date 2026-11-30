"""dsw-webacl-is-region-scoped."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-webacl-is-region-scoped"
GROUP = "dsw-webacl-derivation"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A REGIONAL WebACL exists only at its own region's endpoint: another region's ListWebACLs
    omits it, that region's GetWebACL reports WAFNonexistentItemException with AWS's exact
    not-found message, and the same name is free to reuse there for an unrelated WebACL."""
    waf = ctx.client("wafv2")
    # Region literals: any SECOND region will do; these two are picked only so it differs from ctx.region.
    other_region = "us-west-2" if ctx.region != "us-west-2" else "us-east-1"
    other = ctx.client("wafv2", region=other_region)
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)

    assert _names_listed(waf, name) == [name], f"home region does not list {name!r}"
    assert _names_listed(other, name) == [], (
        f"{other_region} lists {_names_listed(other, name)!r} — the WebACL leaked across regions"
    )
    code, message = _error(lambda: other.get_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"]))
    assert code == "WAFNonexistentItemException", (
        f"{other_region} GetWebACL for the home WebACL answered {code!r}"
    )
    assert message == _NONEXISTENT_MESSAGE, (
        f"{other_region} GetWebACL for the home WebACL said {message!r}"
    )
    twin = _create_acl(ctx, other, name, [_rate_rule()], Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert twin["Id"] != summary["Id"], f"the twin got the same id {twin['Id']!r}"
    assert f":{other_region}:" in twin["ARN"], f"twin ARN {twin['ARN']!r} does not name {other_region}"


_SCOPE = "REGIONAL"

#: WAFNonexistentItemException's message for a web ACL that does not exist.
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
    return _create_acl(
        ctx, waf, name, [_rate_rule()],
        Description=_ESTATE_DESCRIPTION, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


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
    """Every REGIONAL WebACL name under prefix, paginated."""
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
