"""get-profile-refused-for-a-group-without-data-is-audited-with-its-error."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-profile-refused-for-a-group-without-data-is-audited-with-its-error"
GROUP = "management-events"
SERVICES = ["cloudtrail", "codeguruprofiler"]

# CloudTrail delivers to event history in about 5 minutes on average, with no documented bound.
_DELIVERY_BUDGET_S = 900.0
_SOURCE = "codeguru-profiler.amazonaws.com"
_NO_PROFILES = "No profiles found for the requested time range!"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; an acceptance raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was accepted, expected a refusal")


def _records(ct, group: str, since: datetime.datetime) -> list[dict]:
    """Delivered CodeGuru Profiler events whose request named ``group``."""
    out = []
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if (record.get("requestParameters") or {}).get("profilingGroupName") == group:
                    out.append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read is no answer yet.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetProfile on a group no agent reported to is refused with ResourceNotFoundException; its
    CloudTrail event records errorCode NotFoundException, no message, and the group and period sent.

    Reference: https://docs.aws.amazon.com/codeguru/latest/profiler-ug/cloudtrail.html
    """
    cgp, ct = ctx.client("codeguruprofiler"), ctx.client("cloudtrail")
    group = ctx.unique_name("sim2real-xsvc-cgp-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    cgp.create_profiling_group(
        profilingGroupName=group, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    # The control: the same group answers a read that succeeds.
    described = cgp.describe_profiling_group(profilingGroupName=group)["profilingGroup"]
    assert described["name"] == group, f"describe returned {described['name']!r}"

    code, message = _refusal(lambda: cgp.get_profile(profilingGroupName=group, period="PT5M"))
    assert code == "ResourceNotFoundException", f"GetProfile refused with {code!r}: {message!r}"
    assert message == _NO_PROFILES, f"GetProfile message {message!r}"

    left = ctx.time_left()
    budget_s = _DELIVERY_BUDGET_S if left is None else max(30.0, min(_DELIVERY_BUDGET_S, left - 90))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        by_name = {r["eventName"]: r for r in _records(ct, group, since)}
        if {"GetProfile", "DescribeProfilingGroup"} <= set(by_name):
            break
        assert time.monotonic() < deadline, (
            f"within {budget_s:.0f} s event history held only {sorted(by_name)} for the group"
        )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)

    refused, control = by_name["GetProfile"], by_name["DescribeProfilingGroup"]
    observed = {
        "source": refused["eventSource"],
        "errorCode": refused.get("errorCode"),
        "errorMessage": refused.get("errorMessage"),
        "request": refused["requestParameters"] == {"profilingGroupName": group, "period": "PT5M"},
        "request_members": sorted(refused["requestParameters"] or {}),
        "responseElements": refused.get("responseElements"),
        "readOnly": refused["readOnly"],
        "control_error": control.get("errorCode"),
        "control_readOnly": control["readOnly"],
    }
    expected = {
        "source": _SOURCE,
        # The audit record names the refusal by its own code, not the one the API answered.
        "errorCode": "NotFoundException",
        "errorMessage": None,
        "request": True,
        "request_members": ["period", "profilingGroupName"],
        "responseElements": None,
        "readOnly": True,
        "control_error": None,
        "control_readOnly": True,
    }
    assert observed == expected, f"GetProfile audit record {observed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
