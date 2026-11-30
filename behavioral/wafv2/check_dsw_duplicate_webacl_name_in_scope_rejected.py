"""dsw-duplicate-webacl-name-in-scope-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-duplicate-webacl-name-in-scope-rejected"
GROUP = "dsw-webacl-create"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateWebACL reusing an existing WebACL's name in the same scope is rejected with
    WAFDuplicateItemException and its exact message, leaving exactly one WebACL by that name.
    A distinct name succeeds, and so does the identical name in a different scope, pinning the rejection to the (name, scope) pair rather than to the name string alone.
    """
    waf = ctx.client("wafv2")
    # CLOUDFRONT-scope WAF operations are only valid against the us-east-1 endpoint.
    cf_waf = ctx.client("wafv2", region="us-east-1")
    name = ctx.unique_name("sim2real-dsw-")
    _estate_acl(ctx, waf, name)

    code, message = _error(lambda: waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Block": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[]))
    assert code == "WAFDuplicateItemException", f"the duplicate create answered {code!r}"
    assert message == _DUPLICATE_MESSAGE, f"the duplicate create's message was {message!r}"
    assert _names_listed(waf, name) == [name], (
        f"after the rejected duplicate, ListWebACLs shows {_names_listed(waf, name)!r}"
    )

    distinct_name_control = _create_acl(ctx, waf, f"{name}-2", [_rate_rule()])
    assert distinct_name_control["Name"] == f"{name}-2", (
        f"the distinct-name control returned {distinct_name_control!r}"
    )

    cross_scope_twin = _create_acl(
        ctx, cf_waf, name, [], scope=_CLOUDFRONT_SCOPE, metric=_CLOUDFRONT_ACL_METRIC,
    )
    assert cross_scope_twin["Name"] == name, (
        f"the identical name under CLOUDFRONT scope returned {cross_scope_twin!r}"
    )
    assert _names_listed(cf_waf, name, scope=_CLOUDFRONT_SCOPE) == [name], (
        f"CLOUDFRONT ListWebACLs shows "
        f"{_names_listed(cf_waf, name, scope=_CLOUDFRONT_SCOPE)!r}"
    )


_SCOPE = "REGIONAL"
_CLOUDFRONT_SCOPE = "CLOUDFRONT"

#: The WebACL the estate declares: default Allow, one rate-based rule blocking an IP above 2000
#: requests per window.
_ESTATE_DESCRIPTION = "Web ACL with basic security rules"
_ESTATE_ACL_METRIC = "WebACLMetric"
_CLOUDFRONT_ACL_METRIC = "WebACLMetricCloudFront"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000

_DUPLICATE_MESSAGE = (
    "AWS WAF couldn’t perform the operation because some resource in your request "
    "is a duplicate of an existing one."
)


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


def _create_acl(ctx, waf, name: str, rules: list, default=None, scope: str = _SCOPE,
                metric: str = _ESTATE_ACL_METRIC, **extra) -> dict:
    """CreateWebACL in the given scope; the delete is registered before anything else can fail."""
    summary = waf.create_web_acl(
        Name=name,
        Scope=scope,
        DefaultAction=default if default is not None else {"Allow": {}},
        VisibilityConfig=_visibility(metric),
        Rules=rules,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"], scope))
    return summary


def _estate_acl(ctx, waf, name: str) -> dict:
    """The estate's WebACL: the rate rule, default Allow, a check-owned name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION)


def _delete_acl(waf, name: str, acl_id: str, scope: str = _SCOPE) -> None:
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock, never a sleep-and-hope."""
    from botocore.exceptions import ClientError

    for _ in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope=scope, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=scope, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"WebACL {name} ({acl_id}) kept losing the lock race; not deleted")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str, scope: str = _SCOPE) -> list[str]:
    """Every WebACL name in scope under prefix, paginated: other checks share this scope concurrently."""
    names: list[str] = []
    kwargs = {"Scope": scope, "Limit": 100}
    while True:
        resp = waf.list_web_acls(**kwargs)
        names.extend(a["Name"] for a in resp.get("WebACLs") or [] if a["Name"].startswith(prefix))
        marker = resp.get("NextMarker")
        if not marker:
            return sorted(names)
        kwargs["NextMarker"] = marker


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
