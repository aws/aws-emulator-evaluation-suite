"""webacl-analytics-mode-follows-create-and-update."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webacl-analytics-mode-follows-create-and-update"
GROUP = "web-acls"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _drop_web_acl(wafv2, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token; gone already counts as deleted."""
    for _ in range(3):
        try:
            token = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            wafv2.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"web ACL {name!r} kept changing its lock token during delete")


def _mode(wafv2, name: str, acl_id: str) -> tuple[bool, object, str]:
    """Whether GetWebACL returns AnalyticsConfig, its stored mode, and the lock token."""
    got = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    acl = got["WebACL"]
    present = "AnalyticsConfig" in acl
    return present, acl["AnalyticsConfig"].get("Mode") if present else None, got["LockToken"]


def _update(wafv2, name: str, acl_id: str, token: str, analytics: dict | None) -> str:
    extra = {} if analytics is None else {"AnalyticsConfig": analytics}
    return wafv2.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[], VisibilityConfig=_visibility(name), **extra,
    )["NextLockToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A regional web ACL stores the security analytics mode CreateWebACL and UpdateWebACL set:
    CROSS_REGION when asked, DISABLED when switched off, and off when the setting is omitted.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-security-analytics-enabling.html
    """
    wafv2 = ctx.client("wafv2")

    name = ctx.unique_name("sim2real-acl-an-")
    acl_id = wafv2.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility(name), AnalyticsConfig={"Mode": "CROSS_REGION"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _drop_web_acl(wafv2, name, acl_id))

    _, mode, token = _mode(wafv2, name, acl_id)
    assert mode == "CROSS_REGION", f"created with CROSS_REGION, GetWebACL reports {mode!r}"

    _update(wafv2, name, acl_id, token, {"Mode": "DISABLED"})
    _, mode, token = _mode(wafv2, name, acl_id)
    assert mode == "DISABLED", f"updated to DISABLED, GetWebACL reports {mode!r}"

    _update(wafv2, name, acl_id, token, {"Mode": "CROSS_REGION"})
    _, mode, token = _mode(wafv2, name, acl_id)
    assert mode == "CROSS_REGION", f"re-enabled with CROSS_REGION, GetWebACL reports {mode!r}"

    # UpdateWebACL replaces the whole configuration: an omitted setting reverts to off,
    # which GetWebACL reports by returning no AnalyticsConfig at all.
    _update(wafv2, name, acl_id, token, None)
    present, mode, _ = _mode(wafv2, name, acl_id)
    assert not present, f"an update omitting AnalyticsConfig still returns it with mode {mode!r}"

    plain = ctx.unique_name("sim2real-acl-pl-")
    plain_id = wafv2.create_web_acl(
        Name=plain, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility(plain), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _drop_web_acl(wafv2, plain, plain_id))

    present, mode, _ = _mode(wafv2, plain, plain_id)
    assert not present, (
        f"a regional web ACL created without AnalyticsConfig returns it with mode {mode!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
