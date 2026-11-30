"""dsw-list-summary-agrees-with-get-including-undeclared-empty-description."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-list-summary-agrees-with-get-including-undeclared-empty-description"
GROUP = "dsw-webacl-config"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListWebACLs' summary carries the same Id, ARN, LockToken and Description as GetWebACL, and a
    WebACL created with no description reads back as the empty string in both, not an absent key.
    """
    waf = ctx.client("wafv2")
    prefix = ctx.unique_name("sim2real-dsw-")
    described = _estate_acl(ctx, waf, f"{prefix}-desc")
    bare = _create_acl(ctx, waf, f"{prefix}-bare", [_rate_rule()])

    by_name = {s["Name"]: s for s in _summaries(waf) if s["Name"].startswith(prefix)}
    assert sorted(by_name) == [f"{prefix}-bare", f"{prefix}-desc"], (
        f"ListWebACLs returned {sorted(by_name)!r} under the check's prefix"
    )
    for created, want_desc in ((described, _ESTATE_DESCRIPTION), (bare, "")):
        listed = by_name[created["Name"]]
        acl, token = _get(waf, created["Name"], created["Id"])
        assert (listed["Id"], listed["ARN"]) == (acl["Id"], acl["ARN"]), (
            f"summary {listed!r} disagrees with GetWebACL on id/ARN {(acl['Id'], acl['ARN'])!r}"
        )
        assert listed["LockToken"] == token, (
            f"summary LockToken {listed['LockToken']!r} differs from GetWebACL's {token!r} with no "
            f"write in between"
        )
        assert listed.get("Description") == want_desc, (
            f"{created['Name']}: summary description {listed.get('Description')!r}, want {want_desc!r}"
        )
        assert acl.get("Description") == want_desc, (
            f"{created['Name']}: GetWebACL description {acl.get('Description')!r}, want {want_desc!r}"
        )



_SCOPE = "REGIONAL"
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}

#: Reference WebACL: default Allow, one rate-based rule blocking an IP above 2000 requests per
#: window.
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
    """CreateWebACL in REGIONAL scope, managed-tagged unless untagged; the delete is registered
    before anything else can fail."""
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
    """The reference WebACL (default Allow, one rate rule) under the given name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION)


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; a bounded retry on WAFOptimisticLockException."""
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
    """Every REGIONAL WebACL name under prefix, paginated: other WebACLs may exist."""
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
