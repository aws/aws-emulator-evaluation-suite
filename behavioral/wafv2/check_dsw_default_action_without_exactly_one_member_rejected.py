"""dsw-default-action-without-exactly-one-member-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-default-action-without-exactly-one-member-rejected"
GROUP = "dsw-webacl-create"
SERVICES = ["wafv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A WebACL's DefaultAction must name exactly one of Allow or Block: an empty DefaultAction, and
    one naming both, are rejected with WAFInvalidParameterException and create nothing, while Allow
    alone is accepted and stored.
    """
    from botocore.config import Config

    waf = ctx.client("wafv2")
    raw = ctx.client("wafv2", config=Config(parameter_validation=False))
    prefix = ctx.unique_name("sim2real-dsw-")
    for label, default in (("empty", {}), ("both", {"Allow": {}, "Block": {}})):
        err = _error(lambda d=default, lbl=label: raw.create_web_acl(
            Name=f"{prefix}-{lbl}", Scope=_SCOPE, DefaultAction=d,
            VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[_rate_rule()]))
        assert err["Code"] == "WAFInvalidParameterException", f"a {label} DefaultAction answered {err!r}"
        assert err["Message"] == _invalid_default_action_message(), (
            f"a {label} DefaultAction's message was {err['Message']!r}"
        )
    assert _names_listed(waf, prefix) == [], f"rejected creates left {_names_listed(waf, prefix)!r}"

    ok = _create_acl(ctx, waf, f"{prefix}-ok", [_rate_rule()])
    acl, _ = _get(waf, ok["Name"], ok["Id"])
    assert acl["DefaultAction"] == {"Allow": {}}, f"control stored {acl['DefaultAction']!r}"


_SCOPE = "REGIONAL"

#: The WebACL the estate declares: default Allow, one rate-based rule blocking an IP above 2000
#: requests per window.
_ESTATE_DESCRIPTION = "Web ACL with basic security rules"
_ESTATE_ACL_METRIC = "WebACLMetric"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000

_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}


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


def _error(fn) -> dict:
    """The ClientError's Code and Message. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        body = exc.response["Error"]
        return {"Code": body["Code"], "Message": body.get("Message")}
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _invalid_default_action_message() -> str:
    """The exact WAFInvalidParameterException message for a DefaultAction naming zero or two
    members; the service reports both the same way."""
    return ("Error reason: You have used none or multiple values for a field that requires "
            "exactly one value., field: DEFAULT_ACTION, parameter: DefaultAction")


def _names_listed(waf, prefix: str) -> list[str]:
    """Every REGIONAL WebACL name under prefix, paginated: the account is shared with concurrent
    runs."""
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
