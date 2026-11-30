"""update-of-a-deleted-room-is-rejected-and-audited-as-not-found."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-of-a-deleted-room-is-rejected-and-audited-as-not-found"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ivschat"]

_SOURCE = "ivschat.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 30.0


def _refusal(fn) -> tuple[str, str, str]:
    """``(code, message, request id)`` of the error ``fn`` raised; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cleanup_room(ivschat, arn: str) -> None:
    try:
        ivschat.delete_room(identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _history(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """ivschat records in event history for the request ids in ``ids``; a throttle reads as none."""
    out: dict[str, dict] = {}
    try:
        for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        ):
            for entry in page["Events"]:
                doc = json.loads(entry["CloudTrailEvent"])
                if doc.get("requestID") in ids:
                    out[doc["requestID"]] = doc
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return out


def _until_audited(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Poll until each id in ``ids`` has a record; the pause doubles from 2 s, capped at 30 s."""
    give_up = time.monotonic() + _DELIVERY_BUDGET_S
    pause = _FIRST_PAUSE_S
    out = _history(ct, since, ids)
    while set(out) != ids:
        if time.monotonic() > give_up:
            got = sorted(d["eventName"] for d in out.values())
            raise AssertionError(f"{_DELIVERY_BUDGET_S:.0f} s passed with only {got} audited")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        out = _history(ct, since, ids)
    return out


@tags("axis:rejection", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateRoom on a room already deleted is refused as not found, changes nothing, and is still
    audited: the refused call's record carries that code and message, the live update's none.

    Reference: https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/cloudtrail.html
    """
    ivschat, ct = ctx.client("ivschat"), ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = ivschat.create_room(name=ctx.unique_name("sim2real-ct-gone-"), tags={"sim2real": CHECK})[
        "arn"
    ]
    ctx.on_cleanup(lambda a=arn: _cleanup_room(ivschat, a))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:ivschat:{re.escape(ctx.region)}:{ctx.account}:room/[A-Za-z0-9]{{12}}",
        arn,
    ), f"CreateRoom returned an ARN of another shape ({len(arn)} chars)"

    live = ivschat.update_room(identifier=arn, maximumMessageRatePerSecond=7)
    assert live["maximumMessageRatePerSecond"] == 7, f"live update returned {live!r}"
    ivschat.delete_room(identifier=arn)

    code, message, refused_rid = _refusal(
        lambda: ivschat.update_room(identifier=arn, maximumMessageRatePerSecond=9)
    )
    assert (code, message) == ("ResourceNotFoundException", f"Resource: {arn} not found"), (
        f"UpdateRoom on the deleted room answered {(code, message)!r}"
    )
    read_code, read_message, _ = _refusal(lambda: ivschat.get_room(identifier=arn))
    assert (read_code, read_message) == ("ResourceNotFoundException", f"Resource: {arn} not found"), (
        f"the refused update changed something: GetRoom answered {(read_code, read_message)!r}"
    )

    live_rid = live["ResponseMetadata"]["RequestId"]
    records = _until_audited(ct, since, {live_rid, refused_rid})
    accepted, refused = records[live_rid], records[refused_rid]
    for label, rec in (("accepted", accepted), ("refused", refused)):
        assert rec["eventName"] == "UpdateRoom", f"{label} call audited as {rec['eventName']!r}"
        assert rec["eventSource"] == _SOURCE, f"{label} eventSource: {rec['eventSource']!r}"
        assert rec["readOnly"] is False, f"{label} UpdateRoom readOnly: {rec['readOnly']!r}"
        assert rec["requestParameters"]["identifier"] == arn, f"{label} record names another room"
    assert accepted.get("errorCode") is None, f"accepted update audited {accepted.get('errorCode')!r}"
    assert refused.get("errorCode") == "ResourceNotFoundException", (
        f"refused update audited errorCode {refused.get('errorCode')!r}"
    )
    refusal = refused["responseElements"]
    assert (refusal["Code"], refusal["Message"]) == (
        "ResourceNotFoundException",
        f"Resource: {arn} not found",
    ), f"refused update audited the answer {(refusal.get('Code'), refusal.get('Message'))!r}"
    assert refusal["Details"]["resourceType"] == "ROOM", f"refusal details: {refusal['Details']!r}"
    assert refused["requestParameters"]["maximumMessageRatePerSecond"] == 9, (
        f"refused update audited {refused['requestParameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
