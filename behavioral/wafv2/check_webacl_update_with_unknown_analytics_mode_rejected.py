"""webacl-update-with-unknown-analytics-mode-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webacl-update-with-unknown-analytics-mode-rejected"
GROUP = "web-acls"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _vis(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": name}


def _remove_acl(wafv2, name: str, acl_id: str) -> None:
    """Delete the web ACL, re-reading its lock token if it moved; not-found means gone."""
    for _ in range(3):
        try:
            lock = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            wafv2.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"could not delete web ACL {name!r}: its lock token kept moving")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWebACL refuses an AnalyticsConfig mode outside CROSS_REGION and DISABLED, keeping the
    stored mode and lock token, and the same update with DISABLED then succeeds.
    """
    wafv2 = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-acl-badmode-")

    acl_id = wafv2.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[], VisibilityConfig=_vis(name),
        AnalyticsConfig={"Mode": "CROSS_REGION"}, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _remove_acl(wafv2, name, acl_id))

    held = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    lock = held["LockToken"]
    assert held["WebACL"].get("AnalyticsConfig") == {"Mode": "CROSS_REGION"}, (
        f"stored analytics config is {held['WebACL'].get('AnalyticsConfig')!r}"
    )

    def update(mode: str):
        return wafv2.update_web_acl(
            Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock, DefaultAction={"Allow": {}},
            Rules=[], VisibilityConfig=_vis(name), AnalyticsConfig={"Mode": mode},
        )

    got = _refusal(lambda: update("SAME_REGION"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value 'SAME_REGION' at 'analyticsConfig.mode' failed to "
        "satisfy constraint: Member must satisfy enum value set: [CROSS_REGION, DISABLED]"
    )), (
        f"the unknown mode SAME_REGION answered {got!r}"
    )

    kept = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert kept["WebACL"].get("AnalyticsConfig") == {"Mode": "CROSS_REGION"}, (
        f"after the refusal the analytics config is {kept['WebACL'].get('AnalyticsConfig')!r}"
    )
    assert kept["LockToken"] == lock, "the refused update advanced the lock token"

    nxt = update("DISABLED")["NextLockToken"]
    done = wafv2.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert done["WebACL"].get("AnalyticsConfig") == {"Mode": "DISABLED"}, (
        f"after the DISABLED update the analytics config is {done['WebACL'].get('AnalyticsConfig')!r}"
    )
    assert done["LockToken"] == nxt, "GetWebACL must return the token UpdateWebACL handed back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
