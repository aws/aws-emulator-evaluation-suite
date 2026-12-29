"""modify-selfservice-permissions-unknown-directory-rejected-and-recorded."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-selfservice-permissions-unknown-directory-rejected-and-recorded"
GROUP = "audit"
SERVICES = ["cloudtrail", "workspaces"]

_TRAIL_WAIT_S = 900.0


def _records_for(ct, since, event_name: str, directory_id: str) -> list:
    """Event-history records of ``event_name`` since ``since`` whose request names ``directory_id``."""
    kw = {
        "StartTime": since,
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
    }
    out = []
    for page in ct.get_paginator("lookup_events").paginate(**kw):
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if directory_id in json.dumps(record.get("requestParameters") or {}):
                out.append(record)
    return out


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifySelfservicePermissions on a directory id never registered is refused, the refusal is
    recorded as a ModifySelfservicePermissions event with its errorCode, and a read naming the same
    id answers empty and is recorded without one.
    """
    ws = ctx.client("workspaces")
    ct = ctx.client("cloudtrail")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    # A directory id of the documented d- form that no directory in this account holds.
    directory_id = "d-0000000000"

    seen = ws.describe_workspace_directories(DirectoryIds=[directory_id])["Directories"]
    assert seen == [], f"DescribeWorkspaceDirectories for an unregistered id returned {seen!r}"

    perms = {"RestartWorkspace": "ENABLED", "ChangeComputeType": "DISABLED"}
    try:
        got = ws.modify_selfservice_permissions(ResourceId=directory_id, SelfservicePermissions=perms)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"ModifySelfservicePermissions on an unregistered directory answered {got!r}")
    assert refused == (
        "ResourceNotFoundException",
        "The specified directory could not be found. Confirm that the directory exists in your AWS "
        "account and that you own the directory.",
    ), f"ModifySelfservicePermissions answered {refused!r}"

    deadline = time.monotonic() + max(30.0, min(_TRAIL_WAIT_S, (ctx.time_left() or 1200.0) - 120.0))
    pause = 2.0
    while True:
        modify = _records_for(ct, since, "ModifySelfservicePermissions", directory_id)
        reads = _records_for(ct, since, "DescribeWorkspaceDirectories", directory_id)
        if modify and reads:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held {len(modify)} ModifySelfservicePermissions and {len(reads)} "
                f"DescribeWorkspaceDirectories record(s) naming the directory id"
            )
        # Back off: event history delivers in minutes and LookupEvents allows 2 requests a second.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    for r in modify:
        got = (r.get("eventSource"), r.get("readOnly"), r.get("errorCode"), r.get("recipientAccountId"))
        assert got == ("workspaces.amazonaws.com", False, refused[0], ctx.account), (
            f"a ModifySelfservicePermissions record carried source/readOnly/errorCode {got[:3]!r}"
        )
    for r in reads:
        got = (r.get("eventSource"), r.get("readOnly"), r.get("errorCode"), r.get("recipientAccountId"))
        assert got == ("workspaces.amazonaws.com", True, None, ctx.account), (
            f"a DescribeWorkspaceDirectories record carried source/readOnly/errorCode {got[:3]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
