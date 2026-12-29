"""ip-group-rule-changes-and-delete-recorded-against-the-group-id."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ip-group-rule-changes-and-delete-recorded-against-the-group-id"
GROUP = "audit"
SERVICES = ["cloudtrail", "workspaces"]

_TRAIL_WAIT_S = 900.0
_EVENTS = ("AuthorizeIpRules", "RevokeIpRules", "DeleteIpGroup")


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so a failed delete raises unless AWS says it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _records_for_group(ct, since, event_name: str, gid: str) -> list:
    """Event-history records of ``event_name`` since ``since`` whose request names group ``gid``."""
    kw = {
        "StartTime": since,
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
    }
    out = []
    for page in ct.get_paginator("lookup_events").paginate(**kw):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("groupId") == gid:
                out.append(record)
    return out


def _rules_of(ws, gid: str):
    """The CIDRs DescribeIpGroups reports for the group, or None once it no longer lists it."""
    groups = [g for g in ws.describe_ip_groups(GroupIds=[gid])["Result"] if g["groupId"] == gid]
    return {r["ipRule"] for r in groups[0].get("userRules", [])} if groups else None


def _settles(ctx, read, want, what: str):
    """Re-read until ``read()`` equals ``want``; raise quoting the last answer at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        have = read()
        if have == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {have!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AuthorizeIpRules, RevokeIpRules and DeleteIpGroup on an IP access control group are each
    recorded in CloudTrail event history as a write naming the group id, with the rule sent.
    """
    ws = ctx.client("workspaces")
    ct = ctx.client("cloudtrail")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    name = ctx.unique_name("sim2real-xsvc-ipg-")
    kept, added = "198.51.100.0/24", "203.0.113.16/28"
    gid = ws.create_ip_group(
        GroupName=name,
        GroupDesc="sim2real rule audit",
        UserRules=[{"ipRule": kept, "ruleDesc": "documentation range"}],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g), "ResourceNotFoundException"))

    ws.authorize_ip_rules(GroupId=gid, UserRules=[{"ipRule": added, "ruleDesc": "second range"}])
    _settles(ctx, lambda: _rules_of(ws, gid), {kept, added}, "DescribeIpGroups after AuthorizeIpRules")

    ws.revoke_ip_rules(GroupId=gid, UserRules=[added])
    _settles(ctx, lambda: _rules_of(ws, gid), {kept}, "DescribeIpGroups after RevokeIpRules")

    ws.delete_ip_group(GroupId=gid)
    _settles(ctx, lambda: _rules_of(ws, gid), None, "DescribeIpGroups after DeleteIpGroup")

    deadline = time.monotonic() + max(30.0, min(_TRAIL_WAIT_S, (ctx.time_left() or 1200.0) - 120.0))
    pause = 2.0
    while True:
        found = {e: _records_for_group(ct, since, e, gid) for e in _EVENTS}
        if all(found.values()):
            break
        if time.monotonic() > deadline:
            counts = {e: len(v) for e, v in found.items()}
            raise AssertionError(f"event history records naming the group, per event: {counts!r}")
        # Back off: event history delivers in minutes and LookupEvents allows 2 requests a second.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    for event, records in found.items():
        for r in records:
            got = (r.get("eventSource"), r.get("readOnly"), r.get("errorCode"), r.get("recipientAccountId"))
            assert got == ("workspaces.amazonaws.com", False, None, ctx.account), (
                f"a {event} record carried source/readOnly/errorCode {got[:3]!r}"
            )
    for event in ("AuthorizeIpRules", "RevokeIpRules"):
        sent = [json.dumps(r["requestParameters"].get("userRules")) for r in found[event]]
        assert all(added in s for s in sent), f"{event} records carried userRules {sent!r}, not {added!r}"
        assert not any(kept in s for s in sent), f"{event} records named the untouched rule: {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
