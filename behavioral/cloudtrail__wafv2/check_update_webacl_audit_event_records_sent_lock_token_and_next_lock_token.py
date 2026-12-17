"""update-webacl-audit-event-records-sent-lock-token-and-next-lock-token."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-webacl-audit-event-records-sent-lock-token-and-next-lock-token"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "wafv2"]

_SCOPE = "REGIONAL"
# CloudTrail management events reach LookupEvents minutes after the call; a ceiling, not a wait.
_AUDIT_CEILING_S = 1080.0
_POLL_S = 2.0


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less a margin so the poll fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _drop_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with its current token; one already gone is fine."""
    for _ in range(3):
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
    raise AssertionError(f"web ACL {name!r} could not be deleted: its lock token kept changing")


def _audit_records(ct, event_name: str, since, acl_id: str) -> dict:
    """CloudTrail records of event_name that name acl_id, keyed by requestID."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            rec = json.loads(ev["CloudTrailEvent"])
            if (rec.get("requestParameters") or {}).get("id") == acl_id:
                found[rec["requestID"]] = rec
    return found


def _await_record(ctx, ct, event_name: str, since, acl_id: str, request_id: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, _AUDIT_CEILING_S)
    seen: dict = {}
    while True:
        try:
            seen = _audit_records(ct, event_name, since, acl_id)
        except ClientError as exc:
            # LookupEvents allows 2 requests per second per account and Region.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
        if request_id in seen:
            return seen[request_id]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_name} record with the call's requestID reached LookupEvents; "
                f"{len(seen)} other record(s) named the web ACL"
            )
        time.sleep(_POLL_S)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """The CloudTrail record of UpdateWebACL carries the lockToken the caller sent in
    requestParameters and the token the call returned as responseElements.nextLockToken.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html
    """
    waf = ctx.client("wafv2")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-ctacl-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    summary = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction={"Allow": {}},
        Description="sim2real audit trail of lock tokens",
        VisibilityConfig=_visibility(name.replace("-", "")),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda: _drop_acl(waf, name, acl_id))
    sent_token = summary["LockToken"]

    updated = waf.update_web_acl(
        Name=name,
        Scope=_SCOPE,
        Id=acl_id,
        DefaultAction={"Block": {}},
        Description="sim2real audit trail updated",
        VisibilityConfig=_visibility(name.replace("-", "")),
        LockToken=sent_token,
    )
    next_token = updated["NextLockToken"]
    request_id = updated["ResponseMetadata"]["RequestId"]
    assert next_token != sent_token, "UpdateWebACL returned the same token it was sent"

    current = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert current["LockToken"] == next_token, (
        "GetWebACL's LockToken is not the NextLockToken the update returned"
    )
    assert "Block" in current["WebACL"]["DefaultAction"], current["WebACL"]["DefaultAction"]

    rec = _await_record(ctx, ct, "UpdateWebACL", since, acl_id, request_id)
    assert rec["eventSource"] == "wafv2.amazonaws.com", rec["eventSource"]
    assert rec["eventName"] == "UpdateWebACL", rec["eventName"]
    assert rec["awsRegion"] == ctx.region, f"record Region {rec['awsRegion']!r} != {ctx.region!r}"
    assert "errorCode" not in rec, f"a successful update was recorded with {rec.get('errorCode')!r}"
    params = rec["requestParameters"]
    assert params["name"] == name, "requestParameters.name is not the web ACL's name"
    assert params["scope"] == _SCOPE, f"requestParameters.scope is {params['scope']!r}"
    assert params["description"] == "sim2real audit trail updated", params["description"]
    assert params["lockToken"] == sent_token, (
        "requestParameters.lockToken is not the token the update was sent with"
    )
    assert params["lockToken"] != next_token, "requestParameters.lockToken is the next token"
    assert rec["responseElements"] == {"nextLockToken": next_token}, (
        f"responseElements has keys {sorted(rec['responseElements'] or {})!r}; expected "
        "exactly nextLockToken equal to the token the call returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
