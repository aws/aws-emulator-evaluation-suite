"""dsw-webacl-capacity-equals-check-capacity-and-sums-per-rule."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-webacl-capacity-equals-check-capacity-and-sums-per-rule"
GROUP = "dsw-webacl-capacity"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stored WebACL's Capacity equals CheckCapacity for the same rules and the sum of CheckCapacity
    over each rule alone; a single IP-keyed rate rule costs 2 WCUs.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    # Scope-down and custom-key variants of the rate rule so the sum is over unequal costs.
    rules = [
        _rate_rule(),
        _rate_rule("ScopedRate", 2, 100, ScopeDownStatement={"ByteMatchStatement": {
            "SearchString": b"/login", "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
            "PositionalConstraint": "STARTS_WITH"}}),
        _rate_rule("KeyedRate", 3, 100, AggregateKeyType="CUSTOM_KEYS", CustomKeys=[
            {"Header": {"Name": "x-api-key", "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
            {"IP": {}}]),
    ]
    single = waf.check_capacity(Scope=_SCOPE, Rules=[rules[0]])["Capacity"]
    assert single == 2, f"an IP-keyed rate-based rule costs 2 WCUs, CheckCapacity said {single!r}"
    parts = [waf.check_capacity(Scope=_SCOPE, Rules=[r])["Capacity"] for r in rules]
    whole = waf.check_capacity(Scope=_SCOPE, Rules=rules)["Capacity"]
    assert whole == sum(parts), f"CheckCapacity is not additive: whole {whole!r}, parts {parts!r}"
    assert len(set(parts)) == 3, f"the three rules were chosen to cost differently, got {parts!r}"

    summary = _create_acl(ctx, waf, name, rules)
    acl, _ = _get(waf, name, summary["Id"])
    assert acl["Capacity"] == whole, (
        f"the stored WebACL reports Capacity {acl['Capacity']!r}, CheckCapacity computed {whole!r}"
    )


_SCOPE = "REGIONAL"
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}

#: Baseline WebACL: default Allow, one rate-based rule blocking an IP above 2000 requests.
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


def _create_acl(ctx, waf, name: str, rules: list, default=None, untagged: bool = False,
                **extra) -> dict:
    """CreateWebACL in REGIONAL scope, tagged as managed unless untagged.

    The delete is registered before anything else can fail.
    """
    if not untagged:
        extra.setdefault("Tags", [_MANAGED_TAG])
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
    """The baseline WebACL (one IP rate rule, default Allow) under the given name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION)


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Delete with a fresh LockToken each attempt; bounded retry on the optimistic lock."""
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
    raise RuntimeError(f"WebACL {name} ({acl_id}) kept losing the lock race; not deleted")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated: the account may hold others."""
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
