"""update-webacl-stale-lock-token-rejected-and-audited-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-webacl-stale-lock-token-rejected-and-audited-with-its-error"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "wafv2"]

_SCOPE = "REGIONAL"
_STALE = (
    "WAFOptimisticLockException",
    "AWS WAF couldn’t save your changes because someone changed the resource "
    "after you started to edit it. Reapply your changes.",
)
# CloudTrail management events reach LookupEvents minutes after the call; a ceiling, not a wait.
_AUDIT_CEILING_S = 1080.0
_POLL_S = 2.0


def _remaining(ctx, cap_s: float) -> float:
    """The poll's ceiling, kept inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _vis(acl_name: str) -> dict:
    return {
        "SampledRequestsEnabled": False,
        "CloudWatchMetricsEnabled": False,
        "MetricName": acl_name.replace("-", ""),
    }


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refused call; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the update with a stale lock token was accepted: {out!r}")


def _remove(waf, name: str, acl_id: str) -> None:
    """DeleteWebACL with a fresh token; not-found means it is gone."""
    for _ in range(3):
        try:
            tok = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=tok)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
                return
            if exc.response["Error"]["Code"] != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"web ACL {name!r} not deleted: three lock-token races in a row")


def _trail_record(ctx, ct, since, acl_id: str, request_id: str) -> dict:
    """The UpdateWebACL record whose requestID is request_id, polled until LookupEvents has it."""
    deadline = time.monotonic() + _remaining(ctx, _AUDIT_CEILING_S)
    naming = 0
    while True:
        try:
            naming = 0
            for page in ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdateWebACL"}],
                StartTime=since,
            ):
                for ev in page["Events"]:
                    rec = json.loads(ev["CloudTrailEvent"])
                    if (rec.get("requestParameters") or {}).get("id") != acl_id:
                        continue
                    naming += 1
                    if rec["requestID"] == request_id:
                        return rec
        except ClientError as exc:
            # LookupEvents allows 2 requests per second per account and Region.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the refused UpdateWebACL never reached LookupEvents; {naming} other "
                "UpdateWebACL record(s) named the web ACL"
            )
        time.sleep(_POLL_S)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateWebACL with a superseded lockToken is refused and changes nothing; CloudTrail records
    the refusal with its errorCode, errorMessage and the stale token, and the current token succeeds.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html
    """
    waf = ctx.client("wafv2")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-ctstale-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction={"Allow": {}},
        Description="sim2real original",
        VisibilityConfig=_vis(name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = created["Id"]
    ctx.on_cleanup(lambda: _remove(waf, name, acl_id))
    first_token = created["LockToken"]

    second_token = waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, DefaultAction={"Allow": {}},
        Description="sim2real first edit", VisibilityConfig=_vis(name), LockToken=first_token,
    )["NextLockToken"]

    code, message, refused_id = _refusal(
        lambda: waf.update_web_acl(
            Name=name, Scope=_SCOPE, Id=acl_id, DefaultAction={"Block": {}},
            Description="sim2real stale edit", VisibilityConfig=_vis(name), LockToken=first_token,
        )
    )
    assert (code, message) == _STALE, f"stale-token update answered {(code, message)!r}"

    after = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert after["WebACL"]["Description"] == "sim2real first edit", after["WebACL"]["Description"]
    assert "Allow" in after["WebACL"]["DefaultAction"], after["WebACL"]["DefaultAction"]
    assert after["LockToken"] == second_token, "the refused update rotated the lock token"

    third = waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, DefaultAction={"Block": {}},
        Description="sim2real stale edit", VisibilityConfig=_vis(name), LockToken=second_token,
    )
    assert third["NextLockToken"] != second_token, "the accepted update kept the old token"
    final = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["WebACL"]
    assert final["Description"] == "sim2real stale edit", final["Description"]
    assert "Block" in final["DefaultAction"], final["DefaultAction"]

    rec = _trail_record(ctx, ct, since, acl_id, refused_id)
    assert rec["eventSource"] == "wafv2.amazonaws.com", rec["eventSource"]
    assert rec["errorCode"] == _STALE[0], f"recorded errorCode {rec.get('errorCode')!r}"
    assert rec["errorMessage"] == _STALE[1], f"recorded errorMessage {rec.get('errorMessage')!r}"
    params = rec["requestParameters"]
    assert params["lockToken"] == first_token, (
        "the refused call's record does not carry the stale token it was sent with"
    )
    assert params["description"] == "sim2real stale edit", params["description"]
    assert rec.get("responseElements") is None, (
        f"a refused update was recorded with responseElements {rec.get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
