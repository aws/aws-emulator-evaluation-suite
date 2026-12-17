"""create-alert-manager-definition-event-records-creating-status."""
from __future__ import annotations

import base64
import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alert-manager-definition-event-records-creating-status"
GROUP = "eventing"
SERVICES = ["amp", "cloudtrail"]

# Event history surfaces a management event minutes after the call; this bounds that wait.
_EVENT_BUDGET_S = 900.0
_ACTIVE_BUDGET_S = 240.0
_PAGE_LIMIT = 20

_ROUTING = """alertmanager_config: |
  route:
    receiver: 'audit-sink'
    group_by: ['alertname']
  receivers:
    - name: 'audit-sink'
"""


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


def _until(read, want: str, what: str, budget_s: float) -> str:
    """Poll ``read()`` until it returns ``want``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was {got!r} after {budget_s:.0f}s, wanted {want!r}")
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
            raise AssertionError(f"no {name} record for this run's workspace within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloudTrail records CreateAlertManagerDefinition with the workspace id and the definition
    bytes sent, and a response whose status is CREATING; the definition then becomes ACTIVE.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/logging-using-cloudtrail.html
    """
    amp = ctx.client("amp")
    ct = ctx.client("cloudtrail")
    alias = ctx.unique_name("sim2real-xsvc-am-")
    payload = _ROUTING.encode()

    workspace_id = amp.create_workspace(alias=alias, tags={"sim2real": CHECK})["workspaceId"]
    ctx.on_cleanup(
        _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")
    )
    assert workspace_id.startswith("ws-"), f"workspaceId has an unexpected form: {workspace_id!r}"
    _until(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        "ACTIVE", "workspace status", _cap(ctx, _ACTIVE_BUDGET_S),
    )

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    created = amp.create_alert_manager_definition(workspaceId=workspace_id, data=payload)
    returned = created["status"]["statusCode"]
    assert returned == "CREATING", f"CreateAlertManagerDefinition returned {returned!r}, documented as CREATING"

    record = _find_event(
        ct,
        "CreateAlertManagerDefinition",
        since,
        lambda r: (r.get("requestParameters") or {}).get("workspaceId") == workspace_id,
        _cap(ctx, _EVENT_BUDGET_S),
    )
    assert record["eventSource"] == "aps.amazonaws.com", f"eventSource was {record['eventSource']!r}"
    assert record["readOnly"] is False, f"readOnly was {record['readOnly']!r} for a create"
    assert "errorCode" not in record, f"the accepted create was recorded with errorCode {record.get('errorCode')!r}"
    sent = record["requestParameters"]["data"]
    assert base64.b64decode(sent) == payload, (
        f"requestParameters.data decodes to {base64.b64decode(sent)!r}, not the definition sent"
    )
    recorded = ((record.get("responseElements") or {}).get("status") or {}).get("statusCode")
    assert recorded == "CREATING", f"responseElements.status.statusCode was {recorded!r}, expected 'CREATING'"

    _until(
        lambda: amp.describe_alert_manager_definition(workspaceId=workspace_id)
        ["alertManagerDefinition"]["status"]["statusCode"],
        "ACTIVE", "alert manager definition status", _cap(ctx, _ACTIVE_BUDGET_S),
    )
    stored = amp.describe_alert_manager_definition(workspaceId=workspace_id)["alertManagerDefinition"]["data"]
    assert bytes(stored) == payload, f"the stored definition is {bytes(stored)!r}, not the one recorded"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
