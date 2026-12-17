"""delete-webacl-with-token-kept-by-refused-update."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-webacl-with-token-kept-by-refused-update"
GROUP = "locking"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE_MESSAGE = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _remove(waf, name: str, acl_id: str) -> None:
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed_ids(waf) -> set[str]:
    ids: set[str] = set()
    kwargs = {"Scope": SCOPE, "Limit": 100}
    while True:
        page = waf.list_web_acls(**kwargs)
        ids.update(acl["Id"] for acl in page.get("WebACLs", []))
        if not page.get("NextMarker"):
            return ids
        kwargs["NextMarker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An UpdateWebACL that WAF refuses does not consume the lock token: GetWebACL still reports it,
    and DeleteWebACL with that same token removes the web ACL, which then reads and lists as gone.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-behav-wafkeep-")
    metric = name.replace("-", "")[:120]
    created = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Description="token kept",
        VisibilityConfig=_visibility(metric), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = created["Id"]
    ctx.on_cleanup(lambda: _remove(waf, name, acl_id))

    token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]

    missing_set = (
        f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/ipset/"
        f"{ctx.unique_name('sim2real-behav-wafnoset-')}/{uuid.uuid4()}"
    )
    rule = {
        "Name": "ref-missing-set", "Priority": 0, "Action": {"Block": {}},
        "Statement": {"IPSetReferenceStatement": {"ARN": missing_set}},
        "VisibilityConfig": _visibility("refmissingset"),
    }
    refused = _refusal(lambda: waf.update_web_acl(
        Name=name, Scope=SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Description="token kept", Rules=[rule], VisibilityConfig=_visibility(metric),
    ))
    assert refused == ("WAFNonexistentItemException", GONE_MESSAGE), (
        f"an update referencing a never-created IP set answered {refused!r}"
    )

    held = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)
    assert held["LockToken"] == token, "the refused update rotated the web ACL's lock token"
    assert held["WebACL"].get("Rules") == [], (
        f"the refused update left rules behind: {held['WebACL'].get('Rules')!r}"
    )

    waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)

    gone = _refusal(lambda: waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id))
    assert gone == ("WAFNonexistentItemException", GONE_MESSAGE), (
        f"reading the deleted web ACL answered {gone!r}"
    )
    again = _refusal(
        lambda: waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
    )
    assert again == ("WAFNonexistentItemException", GONE_MESSAGE), (
        f"deleting the deleted web ACL again answered {again!r}"
    )

    deadline = time.monotonic() + 60
    while acl_id in _listed_ids(waf):
        if time.monotonic() > deadline:
            raise AssertionError("ListWebACLs still lists the deleted web ACL after 60 s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
