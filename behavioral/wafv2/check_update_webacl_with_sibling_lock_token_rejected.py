"""update-webacl-with-sibling-lock-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-webacl-with-sibling-lock-token-rejected"
GROUP = "locking"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
STALE_MESSAGE = (
    "AWS WAF couldn’t save your changes because someone changed the resource after you "
    "started to edit it. Reapply your changes."
)


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _drop_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with its current token; only its absence counts as already gone."""
    for attempt in range(6):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFOptimisticLockException", "WAFUnavailableEntityException") \
                    or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _new_acl(ctx, waf, description: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-behav-wafsib-")
    summary = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Description=description,
        VisibilityConfig=_visibility(name.replace("-", "")[:120]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=name, i=summary["Id"]: _drop_acl(waf, n, i))
    return name, summary["Id"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _update(waf, name, acl_id, token, description):
    return waf.update_web_acl(
        Name=name, Scope=SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Description=description, Rules=[],
        VisibilityConfig=_visibility(name.replace("-", "")[:120]),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A lock token is bound to its own web ACL: one current for a sibling web ACL is refused with
    WAFOptimisticLockException and changes nothing, while each token still updates its own web ACL.
    """
    waf = ctx.client("wafv2")
    first, first_id = _new_acl(ctx, waf, "first web acl original")
    second, second_id = _new_acl(ctx, waf, "second web acl original")

    first_token = waf.get_web_acl(Name=first, Scope=SCOPE, Id=first_id)["LockToken"]
    second_token = waf.get_web_acl(Name=second, Scope=SCOPE, Id=second_id)["LockToken"]
    assert first_token != second_token, "two web ACLs reported the same lock token"

    refused = _refusal(
        lambda: _update(waf, first, first_id, second_token, "written with a borrowed token")
    )
    assert refused == ("WAFOptimisticLockException", STALE_MESSAGE), (
        f"updating with the sibling's lock token answered {refused!r}"
    )

    after = waf.get_web_acl(Name=first, Scope=SCOPE, Id=first_id)
    assert after["WebACL"].get("Description") == "first web acl original", (
        f"the refused update changed the Description to {after['WebACL'].get('Description')!r}"
    )
    assert after["LockToken"] == first_token, "the refused update rotated the web ACL's lock token"

    sibling = _update(waf, second, second_id, second_token, "second web acl updated")
    sibling_read = waf.get_web_acl(Name=second, Scope=SCOPE, Id=second_id)
    assert sibling_read["WebACL"].get("Description") == "second web acl updated", (
        f"the sibling's own update read back {sibling_read['WebACL'].get('Description')!r}"
    )
    assert sibling_read["LockToken"] == sibling["NextLockToken"], (
        "the sibling's lock token after its update is not the NextLockToken it returned"
    )

    own = _update(waf, first, first_id, first_token, "first web acl updated")
    own_read = waf.get_web_acl(Name=first, Scope=SCOPE, Id=first_id)
    assert own_read["WebACL"].get("Description") == "first web acl updated", (
        f"the update with the web ACL's own token read back {own_read['WebACL'].get('Description')!r}"
    )
    assert own_read["LockToken"] == own["NextLockToken"], (
        "the web ACL's lock token after its update is not the NextLockToken it returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
