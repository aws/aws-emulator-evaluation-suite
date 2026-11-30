"""dsw-delete-with-stale-lock-token-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-delete-with-stale-lock-token-rejected"
GROUP = "dsw-webacl-lock-token"
SERVICES = ["wafv2"]


#: WAFOptimisticLockException's message, generic across every WAFv2 resource type.
_OPTIMISTIC_LOCK_MESSAGE = (
    "AWS WAF couldn’t save your changes because someone changed the resource "
    "after you started to edit it. Reapply your changes."
)
#: WAFNonexistentItemException's message, generic across every WAFv2 resource type.
_NONEXISTENT_MESSAGE = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteWebACL with a LockToken an earlier update already consumed is rejected with
    WAFOptimisticLockException and leaves the WebACL in place, unchanged; the same delete with
    the current token succeeds and the WebACL is actually gone.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)
    stale = summary["LockToken"]

    fresh = waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=stale, DefaultAction={"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[_rate_rule(limit=3000)],
        Description=_ESTATE_DESCRIPTION,
    )["NextLockToken"]

    code, message = _error(lambda: waf.delete_web_acl(
        Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=stale))
    assert code == "WAFOptimisticLockException", f"the stale-token delete answered {code!r}"
    assert message == _OPTIMISTIC_LOCK_MESSAGE, f"the stale-token delete said {message!r}"

    acl, current = _get(waf, name, summary["Id"])
    assert current == fresh, f"the rejected delete moved the LockToken {fresh!r} -> {current!r}"
    limit = acl["Rules"][0]["Statement"]["RateBasedStatement"]["Limit"]
    assert limit == 3000, f"the rejected delete changed the webacl: limit now {limit!r}"

    waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=fresh)  # positive control
    code, message = _error(lambda: waf.get_web_acl(Name=name, Scope=_SCOPE, Id=summary["Id"]))
    assert code == "WAFNonexistentItemException", f"GetWebACL after the real delete answered {code!r}"
    assert message == _NONEXISTENT_MESSAGE, f"GetWebACL after the real delete said {message!r}"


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
    """The (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
