"""dsw-cloudfront-scope-outside-us-east-1-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-cloudfront-scope-outside-us-east-1-rejected"
GROUP = "dsw-webacl-scope"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Outside us-east-1, ListWebACLs, GetWebACL, UpdateWebACL and DeleteWebACL with Scope
    CLOUDFRONT all answer the identical WAFInvalidParameterException and message before any
    lock-token or existence check runs, while Scope REGIONAL in that region reaches the real WebACL.
    """
    # Region-pinned on purpose: CLOUDFRONT scope is valid only in us-east-1, so the claim needs a
    # region that is not us-east-1, whatever region the account runs in.
    waf = ctx.client("wafv2", region="us-west-2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)
    acl, _ = _get(waf, name, summary["Id"])

    got = _error(lambda: waf.list_web_acls(Scope="CLOUDFRONT"))
    assert got == ("WAFInvalidParameterException", _SCOPE_MESSAGE), f"CLOUDFRONT ListWebACLs answered {got!r}"
    got = _error(lambda: waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=summary["Id"]))
    assert got == ("WAFInvalidParameterException", _SCOPE_MESSAGE), f"CLOUDFRONT GetWebACL answered {got!r}"
    got = _error(lambda: waf.update_web_acl(
        Name=name, Scope="CLOUDFRONT", Id=summary["Id"], LockToken="not-a-real-lock-token",
        DefaultAction=acl["DefaultAction"], VisibilityConfig=acl["VisibilityConfig"],
    ))
    assert got == ("WAFInvalidParameterException", _SCOPE_MESSAGE), (
        f"CLOUDFRONT UpdateWebACL with a bogus LockToken answered {got!r}, not the scope rejection"
    )
    got = _error(lambda: waf.delete_web_acl(
        Name=name, Scope="CLOUDFRONT", Id=summary["Id"], LockToken="not-a-real-lock-token",
    ))
    assert got == ("WAFInvalidParameterException", _SCOPE_MESSAGE), (
        f"CLOUDFRONT DeleteWebACL with a bogus LockToken answered {got!r}, not the scope rejection"
    )

    assert _names_listed(waf, name) == [name], "REGIONAL ListWebACLs does not see the WebACL"
    acl, _ = _get(waf, name, summary["Id"])
    assert acl["Id"] == summary["Id"], f"REGIONAL GetWebACL returned {acl!r}"


_SCOPE = "REGIONAL"
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}
_SCOPE_FIELD = "SCOPE_VALUE"
_SCOPE_PARAMETER = "CLOUDFRONT"
_SCOPE_MESSAGE = (
    f"Error reason: The scope is not valid., field: {_SCOPE_FIELD}, parameter: {_SCOPE_PARAMETER}"
)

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


def _create_acl(ctx, waf, name: str, rules: list, default=None, **extra) -> dict:
    """CreateWebACL in REGIONAL scope, managed-tagged; the delete is registered before anything
    else can fail."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) a real-AWS call raises. Raises if the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
