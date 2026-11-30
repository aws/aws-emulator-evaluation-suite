"""dsw-rate-rule-aggregate-variants-and-custom-default-action-round-trip."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-rate-rule-aggregate-variants-and-custom-default-action-round-trip"
GROUP = "dsw-webacl-config"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """FORWARDED_IP, CUSTOM_KEYS and scoped-down IP rate-based rules and an Allow default action
    with inserted request headers all round-trip with their nested structure intact.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    fwd = {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH"}
    keys = [{"Header": {"Name": "x-api-key", "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
            {"IP": {}}]
    scope_down = {"ByteMatchStatement": {
        "SearchString": b"/login", "FieldToMatch": {"UriPath": {}},
        "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
        "PositionalConstraint": "STARTS_WITH"}}
    default = {"Allow": {"CustomRequestHandling": {"InsertHeaders": [{"Name": "x-waf", "Value": "ok"}]}}}
    rules = [
        _rate_rule("Forwarded", 1, 100, AggregateKeyType="FORWARDED_IP", ForwardedIPConfig=fwd),
        _rate_rule("Keyed", 2, 100, AggregateKeyType="CUSTOM_KEYS", CustomKeys=keys),
        _rate_rule("Scoped", 3, 100, ScopeDownStatement=scope_down),
    ]
    summary = _create_acl(ctx, waf, name, rules, default=default)
    acl, _ = _get(waf, name, summary["Id"])

    assert acl["DefaultAction"] == default, f"default action came back {acl['DefaultAction']!r}"
    got = {r["Name"]: r["Statement"]["RateBasedStatement"] for r in acl["Rules"]}
    assert sorted(got) == ["Forwarded", "Keyed", "Scoped"], f"rules came back {sorted(got)!r}"
    assert got["Forwarded"]["AggregateKeyType"] == "FORWARDED_IP", f"{got['Forwarded']!r}"
    assert got["Forwarded"].get("ForwardedIPConfig") == fwd, f"{got['Forwarded']!r}"
    assert got["Keyed"]["AggregateKeyType"] == "CUSTOM_KEYS", f"{got['Keyed']!r}"
    assert got["Keyed"].get("CustomKeys") == keys, f"custom keys came back {got['Keyed'].get('CustomKeys')!r}"
    assert got["Scoped"]["AggregateKeyType"] == "IP", f"{got['Scoped']!r}"
    assert got["Scoped"].get("ScopeDownStatement") == scope_down, (
        f"scope-down came back {got['Scoped'].get('ScopeDownStatement')!r}"
    )



# ===== helpers =====
_SCOPE = "REGIONAL"
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}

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


def _create_acl(ctx, waf, name: str, rules: list, default=None, untagged: bool = False,
                **extra) -> dict:
    """CreateWebACL in REGIONAL scope, tagged for cleanup unless the check needs it bare; the
    delete is registered before anything else can fail."""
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
    """Every REGIONAL WebACL name under prefix, paginated: the account is shared."""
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
