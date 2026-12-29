"""create-ip-group-duplicate-name-rejected-and-recorded-with-error-code."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ip-group-duplicate-name-rejected-and-recorded-with-error-code"
GROUP = "audit"
SERVICES = ["cloudtrail", "workspaces"]

_TRAIL_WAIT_S = 900.0


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so a failed delete raises unless AWS says it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _records_naming(ct, since, event_name: str, group_name: str) -> list:
    """Every event-history record of ``event_name`` since ``since`` whose request names the group."""
    kw = {
        "StartTime": since,
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
    }
    out = []
    for page in ct.get_paginator("lookup_events").paginate(**kw):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("groupName") == group_name:
                out.append(record)
    return out


def _ids_named(ws, name: str) -> list:
    """Ids of every IP access control group named ``name``, every page of DescribeIpGroups read."""
    ids, token = [], None
    while True:
        page = ws.describe_ip_groups(**({"NextToken": token} if token else {}))
        ids += [g["groupId"] for g in page["Result"] if g["groupName"] == name]
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateIpGroup refused for a taken name is recorded in CloudTrail event history with its
    errorCode and no group id, beside the accepted CreateIpGroup recorded with the returned id.
    """
    ws = ctx.client("workspaces")
    ct = ctx.client("cloudtrail")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    name = ctx.unique_name("sim2real-xsvc-ipg-")
    gid = ws.create_ip_group(
        GroupName=name, GroupDesc="sim2real audit trail", Tags=[{"Key": "sim2real", "Value": name}]
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g), "ResourceNotFoundException"))

    try:
        dup = ws.create_ip_group(GroupName=name, GroupDesc="sim2real audit trail duplicate")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(
            _teardown(lambda g=dup["GroupId"]: ws.delete_ip_group(GroupId=g), "ResourceNotFoundException")
        )
        raise AssertionError(f"a second CreateIpGroup with a taken name was accepted: {dup!r}")
    assert refused == (
        "ResourceAlreadyExistsException",
        f"Encountered an exception while creating IP Group - group already exists for given group name - {name}",
    ), f"the duplicate CreateIpGroup answered {refused!r}"

    # The refused request left exactly the first group under the name.
    settle = time.monotonic() + 60.0
    while True:
        listed = _ids_named(ws, name)
        if listed == [gid]:
            break
        if time.monotonic() > settle:
            raise AssertionError(f"DescribeIpGroups listed {len(listed)} group(s) under the name, not 1")
        time.sleep(1)

    deadline = time.monotonic() + max(30.0, min(_TRAIL_WAIT_S, (ctx.time_left() or 1200.0) - 120.0))
    pause = 2.0
    while True:
        records = _records_naming(ct, since, "CreateIpGroup", name)
        accepted = [r for r in records if "errorCode" not in r]
        failed = [r for r in records if "errorCode" in r]
        if accepted and failed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held {len(accepted)} accepted and {len(failed)} refused CreateIpGroup "
                f"record(s) for the group name"
            )
        # Back off: event history delivers in minutes and LookupEvents allows 2 requests a second.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    for r in accepted + failed:
        got = (r.get("eventSource"), r.get("eventName"), r.get("readOnly"), r.get("recipientAccountId"))
        assert got == ("workspaces.amazonaws.com", "CreateIpGroup", False, ctx.account), (
            f"a CreateIpGroup record carried source/name/readOnly/account {got[:3]!r}"
        )
    assert {(r.get("responseElements") or {}).get("groupId") for r in accepted} == {gid}, (
        "the accepted record did not carry the returned group id"
    )
    assert {r["errorCode"] for r in failed} == {"ResourceAlreadyExistsException"}, (
        f"the refused records carried errorCode {sorted({r['errorCode'] for r in failed})!r}"
    )
    assert all(not r.get("responseElements") for r in failed), (
        f"a refused record carried responseElements {[r.get('responseElements') for r in failed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
