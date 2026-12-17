"""create-workspace-event-records-creating-status."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workspace-event-records-creating-status"
GROUP = "eventing"
SERVICES = ["amp", "cloudtrail"]

# Event history surfaces a management event minutes after the call; this bounds that wait.
_EVENT_BUDGET_S = 900.0
_ACTIVE_BUDGET_S = 240.0
_PAGE_LIMIT = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _workspace_state(amp, workspace_id: str, want: str, budget_s: float) -> str:
    """Poll DescribeWorkspace until its status is ``want``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        state = amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"]
        if state == want:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace status was {state!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(2)


def _find_event(ct, name: str, since, matches, budget_s: float) -> dict:
    """Poll event history for the first ``name`` record ``matches`` accepts; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        token = None
        for _ in range(_PAGE_LIMIT):
            kw = {
                "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
                "StartTime": since,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if matches(record):
                    return record
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"no {name} record for this run's resource within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateWorkspace call is recorded in CloudTrail with the alias it sent and a response
    carrying the new workspace's id, ARN and its initial CREATING status.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/logging-using-cloudtrail.html
    """
    amp = ctx.client("amp")
    ct = ctx.client("cloudtrail")
    alias = ctx.unique_name("sim2real-xsvc-ws-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = amp.create_workspace(alias=alias, tags={"sim2real": CHECK})
    workspace_id = created["workspaceId"]
    ctx.on_cleanup(
        _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"workspaceId has an unexpected form: {workspace_id!r}"
    arn = created["arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:aps:{re.escape(ctx.region)}:{ctx.account}:workspace/{re.escape(workspace_id)}", arn
    ), f"workspace ARN {arn!r} does not name this region, account and workspace id"
    returned = created["status"]["statusCode"]
    assert returned == "CREATING", f"CreateWorkspace returned status {returned!r}, documented as CREATING"

    record = _find_event(
        ct,
        "CreateWorkspace",
        since,
        lambda r: (r.get("responseElements") or {}).get("workspaceId") == workspace_id,
        _cap(ctx, _EVENT_BUDGET_S),
    )
    assert record["eventSource"] == "aps.amazonaws.com", f"eventSource was {record['eventSource']!r}"
    assert record["readOnly"] is False, f"readOnly was {record['readOnly']!r} for a create"
    assert "errorCode" not in record, f"the successful create was recorded with errorCode {record.get('errorCode')!r}"
    assert record["recipientAccountId"] == ctx.account, "the event names another recipient account"
    assert record["awsRegion"] == ctx.region, f"awsRegion was {record['awsRegion']!r}, expected {ctx.region!r}"
    sent = record["requestParameters"]
    assert sent.get("alias") == alias, f"requestParameters.alias was {sent.get('alias')!r}, expected {alias!r}"
    answered = record["responseElements"]
    assert answered.get("arn") == arn, "responseElements.arn differs from the ARN the call returned"
    recorded = (answered.get("status") or {}).get("statusCode")
    assert recorded == "CREATING", f"responseElements.status.statusCode was {recorded!r}, expected 'CREATING'"

    final = _workspace_state(amp, workspace_id, "ACTIVE", _cap(ctx, _ACTIVE_BUDGET_S))
    assert final == "ACTIVE", f"the workspace settled at {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
