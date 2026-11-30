"""create-maintenance-window-refused-call-is-recorded-with-its-error-beside-the-accepted-one."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-maintenance-window-refused-call-is-recorded-with-its-error-beside-the-accepted-one"
GROUP = "cloudtrail-event-history"
SERVICES = ["cloudtrail", "ssm"]

# CloudTrail delivers a management event to Event history in about five minutes on average.
_TRAIL_BUDGET_S = 1200.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _windows_named(ssm, name: str) -> list[str]:
    ids: list[str] = []
    pages = ssm.get_paginator("describe_maintenance_windows").paginate(
        Filters=[{"Key": "Name", "Values": [name]}]
    )
    for page in pages:
        ids.extend(w["WindowId"] for w in page["WindowIdentities"] if w["Name"] == name)
    return ids


def _events_for(ctx, trail, since, names: set[str]) -> dict[str, dict]:
    """The CreateMaintenanceWindow event of each window name, polled until all are in Event history."""
    left = ctx.time_left()
    budget = _TRAIL_BUDGET_S if left is None else min(_TRAIL_BUDGET_S, max(10.0, left - 60.0))
    deadline = time.monotonic() + budget
    found: dict[str, dict] = {}
    while True:
        pages = trail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateMaintenanceWindow"}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                name = (record.get("requestParameters") or {}).get("name")
                if name in names:
                    found[name] = record
        if set(found) == names:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"Event history held {len(found)} of the {len(names)} CreateMaintenanceWindow events "
                f"after {budget:.0f}s"
            )
        # poll-interval: LookupEvents serves two requests a second per account; read every 5 s.
        time.sleep(5)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateMaintenanceWindow calls reach CloudTrail Event history: the accepted call with the
    window id it returned, and a call refused for its cutoff with the same error the caller saw.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html
    """
    ssm = ctx.client("ssm")
    trail = ctx.client("cloudtrail")
    accepted = ctx.unique_name("sim2real-xsvc-mw-")
    refused = ctx.unique_name("sim2real-xsvc-mw-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    duration = 3

    window = ssm.create_maintenance_window(
        Name=accepted, Schedule="rate(7 days)", Duration=duration, Cutoff=duration - 1,
        AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    window_id = window["WindowId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"
    ))

    got = _refusal(lambda: ssm.create_maintenance_window(
        Name=refused, Schedule="rate(7 days)", Duration=duration, Cutoff=duration,
        AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    expected_error = (
        "ValidationException",
        f"Cutoff was {duration} but must be smaller than {duration - 1} (Duration  - 1 )",
    )
    assert got == expected_error, f"a cutoff equal to the duration answered {got!r}"
    assert _windows_named(ssm, refused) == [], "the refused call left a maintenance window behind"
    assert _windows_named(ssm, accepted) == [window_id], "the accepted window is not listed by its name"

    events = _events_for(ctx, trail, since, {accepted, refused})
    for name, record in events.items():
        common = (record.get("eventSource"), record.get("eventName"), record.get("readOnly"),
                  record.get("eventType"), record.get("managementEvent"), record.get("awsRegion"))
        assert common == ("ssm.amazonaws.com", "CreateMaintenanceWindow", False, "AwsApiCall", True,
                          ctx.region), f"event for {name!r} (source, name, readOnly, type, mgmt, region): {common!r}"
        assert record.get("recipientAccountId") == ctx.account, f"event for {name!r} names another account"

    ok = events[accepted]
    ok_params = ok["requestParameters"]
    assert (ok_params.get("duration"), ok_params.get("cutoff")) == (duration, duration - 1), (
        f"accepted event recorded duration/cutoff {(ok_params.get('duration'), ok_params.get('cutoff'))!r}"
    )
    assert "errorCode" not in ok and ok.get("responseElements") == {"windowId": window_id}, (
        f"accepted event errorCode {ok.get('errorCode')!r}, responseElements names the window: "
        f"{ok.get('responseElements') == {'windowId': window_id}}"
    )

    bad = events[refused]
    bad_params = bad["requestParameters"]
    assert (bad_params.get("duration"), bad_params.get("cutoff")) == (duration, duration), (
        f"refused event recorded duration/cutoff {(bad_params.get('duration'), bad_params.get('cutoff'))!r}"
    )
    recorded = (bad.get("errorCode"), bad.get("errorMessage"))
    assert recorded == expected_error, f"refused event recorded error {recorded!r}, the caller saw {got!r}"
    assert bad.get("responseElements") is None, (
        f"refused event carries responseElements {bad.get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
