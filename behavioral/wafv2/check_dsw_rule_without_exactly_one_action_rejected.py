"""dsw-rule-without-exactly-one-action-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-rule-without-exactly-one-action-rejected"
GROUP = "dsw-webacl-create"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule's Action and OverrideAction are a union: with neither set, or with both, CreateWebACL is
    rejected with WAFInvalidParameterException and creates nothing; with Action alone it is accepted.
    """
    waf = ctx.client("wafv2")
    prefix = ctx.unique_name("sim2real-dsw-")
    no_action = _rate_rule()
    no_action.pop("Action")
    both = dict(_rate_rule(), OverrideAction={"None": {}})
    for label, rule in (("none", no_action), ("both", both)):
        error = _error(lambda r=rule, lbl=label: waf.create_web_acl(
            Name=f"{prefix}-{lbl}", Scope=_SCOPE, DefaultAction={"Allow": {}},
            VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[r]))
        assert error["Code"] == "WAFInvalidParameterException", (
            f"a rule with {label} action(s) answered {error!r}"
        )
        assert error["Message"] == _ACTION_UNION_MESSAGE, (
            f"a rule with {label} action(s): expected {_ACTION_UNION_MESSAGE!r}, got {error['Message']!r}"
        )
    assert _names_listed(waf, prefix) == [], f"rejected creates left {_names_listed(waf, prefix)!r}"

    ok = _create_acl(ctx, waf, f"{prefix}-ok", [_rate_rule()])
    acl, _ = _get(waf, ok["Name"], ok["Id"])
    assert acl["Rules"][0]["Action"] == {"Block": {}}, f"control stored {acl['Rules'][0]!r}"


_SCOPE = "REGIONAL"
_ACTION_UNION_MESSAGE = (
    "Error reason: You have used none or multiple values for a field that requires "
    "exactly one value., field: RULE, parameter: Rule"
)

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
        Tags=[{"Key": "sim2real:check", "Value": CHECK}],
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
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock. A failed delete raises."""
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
    raise AssertionError(f"WebACL {name} ({acl_id}) kept losing the lock race across 5 attempts")


def _error(fn) -> dict:
    """The AWS Error dict (Code, Message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated across the account's full list."""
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
