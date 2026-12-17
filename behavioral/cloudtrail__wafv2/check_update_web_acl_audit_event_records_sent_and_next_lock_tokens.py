"""update-web-acl-audit-event-records-sent-and-next-lock-tokens."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-web-acl-audit-event-records-sent-and-next-lock-tokens"
GROUP = "audit"
SERVICES = ["cloudtrail", "wafv2"]

_AUDIT_BUDGET_S = 1200.0
_AUDIT_POLL_MAX_S = 20.0
_PAGE_CAP = 20
_ALLOW = {"Allow": {}}


def _visibility(metric: str) -> dict:
    return {
        "SampledRequestsEnabled": False,
        "CloudWatchMetricsEnabled": False,
        "MetricName": metric,
    }


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with its current lock token; a missing ACL counts as deleted."""
    for attempt in range(6):
        try:
            token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _audited_updates(ct, acl_id: str, since: datetime.datetime) -> list[dict]:
    """Every UpdateWebACL record in event history whose request names ``acl_id``."""
    found, token, pages = [], None, 0
    while pages < _PAGE_CAP:
        kw = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "UpdateWebACL"}],
            "StartTime": since,
            "MaxResults": 50,
        }
        if token:
            kw["NextToken"] = token
        page = ct.lookup_events(**kw)
        pages += 1
        for ev in page.get("Events", []):
            record = json.loads(ev["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("id") == acl_id:
                found.append(record)
        token = page.get("NextToken")
        if not token:
            break
    return found


@tags(
    "axis:happy-path", "cap:c2", "concern:eventing", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """The CloudTrail record of an UpdateWebACL carries the lock token the caller sent and the
    nextLockToken the call returned, which is the token a following read and update hold.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html
    """
    waf = ctx.client("wafv2")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-acl-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = waf.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction=_ALLOW,
        Description="audited lock token origin",
        VisibilityConfig=_visibility(name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = created["Id"]
    ctx.on_cleanup(lambda n=name, i=acl_id: _delete_acl(waf, n, i))
    sent_token = created["LockToken"]

    updated = waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, DefaultAction=_ALLOW,
        Description="audited lock token rotated",
        VisibilityConfig=_visibility(name), LockToken=sent_token,
    )
    next_token = updated["NextLockToken"]
    assert next_token != sent_token, (
        f"UpdateWebACL returned the token it was sent as NextLockToken: {next_token!r}"
    )

    read = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    assert read["LockToken"] == next_token, (
        f"GetWebACL holds lock token {read['LockToken']!r}, not the NextLockToken {next_token!r}"
    )
    assert read["WebACL"]["Description"] == "audited lock token rotated", (
        f"the update did not land: description is {read['WebACL'].get('Description')!r}"
    )

    deadline = time.monotonic() + min(_AUDIT_BUDGET_S, max(0.0, (ctx.time_left() or _AUDIT_BUDGET_S) - 90))
    polls = 0
    records = _audited_updates(ct, acl_id, since)
    while not records and time.monotonic() < deadline:
        # backs off from 2 s: event history is rate limited and records land in minutes
        time.sleep(min(_AUDIT_POLL_MAX_S, 2.0 * 1.5 ** polls))
        polls += 1
        records = _audited_updates(ct, acl_id, since)
    assert len(records) == 1, (
        f"expected one audited UpdateWebACL for the web ACL, found {len(records)}: {records!r}"
    )
    rec = records[0]
    assert rec.get("eventSource") == "wafv2.amazonaws.com", rec.get("eventSource")
    assert rec.get("awsRegion") == ctx.region, rec.get("awsRegion")
    assert rec.get("recipientAccountId") == ctx.account, "record names another account"
    assert "errorCode" not in rec, f"the successful update was audited with {rec.get('errorCode')!r}"
    params = rec["requestParameters"]
    assert params.get("name") == name, f"audited name {params.get('name')!r}"
    assert params.get("lockToken") == sent_token, (
        f"audited lockToken {params.get('lockToken')!r} is not the token sent {sent_token!r}"
    )
    elements = rec.get("responseElements") or {}
    assert elements.get("nextLockToken") == next_token, (
        f"audited nextLockToken {elements.get('nextLockToken')!r} is not the returned {next_token!r}"
    )

    second = waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, DefaultAction=_ALLOW,
        Description="audited lock token reused",
        VisibilityConfig=_visibility(name), LockToken=elements["nextLockToken"],
    )
    assert second["NextLockToken"] not in (sent_token, next_token), (
        f"a second update returned an already used token {second['NextLockToken']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
