"""dsw-get-web-acl-omitting-every-identifier-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-get-web-acl-omitting-every-identifier-rejected"
GROUP = "dsw-webacl-addressing"
SERVICES = ["wafv2"]


#: AccessDeniedException's message when GetWebACL carries only Scope: no Name, Id or ARN at all.
_OMITTED_EVERYTHING_MESSAGE = (
    "Critical information is missing in your request: "
    "GetWebACLRequest(name=null, scope={scope}, id=null, aRN=null)."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetWebACL with only Scope — no Name, Id or ARN at all — is rejected with AccessDeniedException
    and its exact message, while the fully addressed Name+Scope+Id form resolves the same WebACL.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)
    got = _error(lambda: waf.get_web_acl(Scope=_SCOPE))
    expected = ("AccessDeniedException", _OMITTED_EVERYTHING_MESSAGE.format(scope=_SCOPE))
    assert got == expected, f"GetWebACL with only Scope answered {got!r}, expected {expected!r}"
    acl, _ = _get(waf, name, summary["Id"])
    assert acl["Name"] == name, f"the fully addressed GetWebACL returned {acl!r}"



_SCOPE = "REGIONAL"

#: A representative WebACL: default Allow, one rate-based rule blocking an IP above 2000 requests
#: per evaluation window.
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


def _create_acl(ctx, waf, name: str, rules: list, default=None, **extra) -> dict:
    """CreateWebACL in REGIONAL scope; the delete is registered before anything else can fail."""
    summary = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction=default if default is not None else {"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC),
        Rules=rules,
        Tags=[{"Key": "sim2real-behavioral-check", "Value": CHECK}],
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"]))
    return summary


def _estate_acl(ctx, waf, name: str) -> dict:
    """Create the representative WebACL under our own unique name."""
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
    """The (code, message) a botocore ClientError carries. Raises if fn() succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
