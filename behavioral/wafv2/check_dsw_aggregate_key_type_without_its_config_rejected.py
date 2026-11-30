"""dsw-aggregate-key-type-without-its-config-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-aggregate-key-type-without-its-config-rejected"
GROUP = "dsw-webacl-create"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AggregateKeyType FORWARDED_IP without a ForwardedIPConfig, and CUSTOM_KEYS without CustomKeys,
    are each rejected by CreateWebACL with the exact WAFInvalidParameterException message and create
    nothing; FORWARDED_IP WITH its config is accepted and its config round-trips.
    """
    waf = ctx.client("wafv2")
    prefix = ctx.unique_name("sim2real-dsw-")
    bad = {
        "fwd": (_rate_rule(AggregateKeyType="FORWARDED_IP"),
                "Error reason: A required field is missing from the parameter., "
                "field: FORWARDED_IP_CONFIG, parameter: RateBasedStatement"),
        "keys": (_rate_rule(AggregateKeyType="CUSTOM_KEYS"),
                 "Error reason: You are missing at-least one of condition between some parameters "
                 "or all parameters of object., field: CUSTOM_KEYS, parameter: RateBasedStatement"),
    }
    for label, (rule, expected_message) in bad.items():
        code, message = _error(lambda r=rule, lbl=label: waf.create_web_acl(
            Name=f"{prefix}-{lbl}", Scope=_SCOPE, DefaultAction={"Allow": {}},
            VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[r]))
        assert code == "WAFInvalidParameterException", f"{label} without its config answered {code!r}"
        assert message == expected_message, f"{label} message was {message!r}"
    assert _names_listed(waf, prefix) == [], f"rejected creates left {_names_listed(waf, prefix)!r}"

    fwd = {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "NO_MATCH"}
    ok = _create_acl(ctx, waf, f"{prefix}-ok",
                     [_rate_rule(AggregateKeyType="FORWARDED_IP", ForwardedIPConfig=fwd)])
    acl, _ = _get(waf, ok["Name"], ok["Id"])
    stored = acl["Rules"][0]["Statement"]["RateBasedStatement"]
    assert stored.get("ForwardedIPConfig") == fwd, f"control stored {stored!r}"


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


def _create_acl(ctx, waf, name: str, rules: list, default=None, **extra) -> dict:
    """The delete is registered before anything else can fail."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated: the account is shared with concurrent runs."""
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
