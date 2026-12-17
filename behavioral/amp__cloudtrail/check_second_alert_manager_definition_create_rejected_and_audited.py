"""second-alert-manager-definition-create-rejected-and-audited."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-alert-manager-definition-create-rejected-and-audited"
GROUP = "eventing"
SERVICES = ["amp", "cloudtrail"]

# Event history surfaces a management event minutes after the call; this bounds that wait.
_EVENT_BUDGET_S = 900.0
_ACTIVE_BUDGET_S = 240.0
_PAGE_LIMIT = 20

_CONFLICT = "This alert manager definition already exists for this workspace."


def _definition(receiver: str) -> bytes:
    return (
        "alertmanager_config: |\n"
        "  route:\n"
        f"    receiver: '{receiver}'\n"
        "  receivers:\n"
        f"    - name: '{receiver}'\n"
    ).encode()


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _records(ct, name: str, since, workspace_id: str, settled, budget_s: float) -> list[dict]:
    """Poll event history until this workspace's ``name`` records satisfy ``settled``."""
    deadline = time.monotonic() + budget_s
    while True:
        found, token = [], None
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
                if (record.get("requestParameters") or {}).get("workspaceId") == workspace_id:
                    found.append(record)
            token = page.get("NextToken")
            if not token:
                break
        if found and settled(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{name} records for this workspace did not settle within {budget_s:.0f}s: "
                f"{[r.get('errorCode') for r in found]!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateAlertManagerDefinition on a workspace that has one is refused with
    ConflictException, leaves the first definition in place, and CloudTrail records the refusal.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/logging-using-cloudtrail.html
    """
    amp = ctx.client("amp")
    ct = ctx.client("cloudtrail")
    alias = ctx.unique_name("sim2real-xsvc-amdup-")
    first, second = _definition("first-sink"), _definition("second-sink")

    workspace_id = amp.create_workspace(alias=alias, tags={"sim2real": CHECK})["workspaceId"]
    ctx.on_cleanup(
        _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")
    )
    assert workspace_id.startswith("ws-"), f"workspaceId has an unexpected form: {workspace_id!r}"
    _until(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        "ACTIVE", "workspace status", _cap(ctx, _ACTIVE_BUDGET_S),
    )

    def definition_state() -> str:
        return amp.describe_alert_manager_definition(workspaceId=workspace_id)[
            "alertManagerDefinition"]["status"]["statusCode"]

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    amp.create_alert_manager_definition(workspaceId=workspace_id, data=first)
    _until(definition_state, "ACTIVE", "first definition status", _cap(ctx, _ACTIVE_BUDGET_S))

    got = _refusal(lambda: amp.create_alert_manager_definition(workspaceId=workspace_id, data=second))
    assert got == ("ConflictException", _CONFLICT), f"the second create was refused with {got!r}"

    kept = amp.describe_alert_manager_definition(workspaceId=workspace_id)["alertManagerDefinition"]
    assert bytes(kept["data"]) == first, f"the refused create changed the definition to {bytes(kept['data'])!r}"

    records = _records(
        ct, "CreateAlertManagerDefinition", since, workspace_id,
        lambda rs: len({r.get("errorCode") for r in rs}) >= 2,
        _cap(ctx, _EVENT_BUDGET_S),
    )
    refused = [r for r in records if r.get("errorCode") == "ConflictException"]
    accepted = [r for r in records if "errorCode" not in r]
    assert refused and accepted, f"recorded errorCodes were {[r.get('errorCode') for r in records]!r}"
    assert refused[0]["eventSource"] == "aps.amazonaws.com", f"eventSource was {refused[0]['eventSource']!r}"
    assert not (refused[0].get("responseElements") or {}).get("status"), (
        f"the refused call was recorded with a status: {refused[0].get('responseElements')!r}"
    )
    stray = {r.get("errorCode") for r in records} - {None, "ConflictException"}
    assert not stray, f"unexpected errorCodes recorded for this workspace: {sorted(stray)!r}"

    amp.put_alert_manager_definition(workspaceId=workspace_id, data=second)
    _until(definition_state, "ACTIVE", "replaced definition status", _cap(ctx, _ACTIVE_BUDGET_S))
    replaced = amp.describe_alert_manager_definition(workspaceId=workspace_id)["alertManagerDefinition"]
    assert bytes(replaced["data"]) == second, f"PutAlertManagerDefinition left {bytes(replaced['data'])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
