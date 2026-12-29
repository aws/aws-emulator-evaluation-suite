"""lookup-events-read-only-value-casing-rejected."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-read-only-value-casing-rejected"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

# Event history can take many minutes to list a call.
_HISTORY_WAIT_S = 900.0
# LookupEvents serves two requests a second per account, so polling backs off.
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 15.0
_BAD_VALUE = "Lookup attribute key is invalid."
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the lookup was accepted with {len(resp.get('Events', []))} events instead of refused"
    )


def _own_record(ct, name, since, request_id, deadline) -> dict:
    """This run's ``name`` record, found by request id once event history lists it."""
    attrs = [{"AttributeKey": "EventName", "AttributeValue": name}]
    pause = _FIRST_PAUSE_S
    while True:
        for page in ct.get_paginator("lookup_events").paginate(
            StartTime=since, LookupAttributes=attrs
        ):
            for ev in page["Events"]:
                if json.loads(ev["CloudTrailEvent"]).get("requestID") == request_id:
                    return ev
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history never listed this run's {name} call by its request id"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)


def _read_only_hits(ct, value: str, start, end) -> dict:
    """EventId -> ReadOnly flag for every event a ReadOnly lookup returns in [start, end]."""
    hits = {}
    for page in ct.get_paginator("lookup_events").paginate(
        StartTime=start,
        EndTime=end,
        LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": value}],
    ):
        hits.update({ev["EventId"]: ev.get("ReadOnly") for ev in page["Events"]})
    return hits


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ReadOnly lookup takes exactly "true" or "false": "true" finds this run's read event and
    "false" finds its write event but not the read, while recased or space-padded spellings of
    either are refused.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-cli.html
    """
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    ghost = ctx.unique_name("sim2real-ct-readonly-")
    try:
        ct.get_trail_status(Name=ghost)
    except ClientError as exc:
        refused = exc
    else:
        raise AssertionError(f"GetTrailStatus answered for {ghost!r}, a trail never made")
    assert refused.response["Error"]["Code"] == "TrailNotFoundException", refused.response["Error"]
    request_id = refused.response["ResponseMetadata"]["RequestId"]
    try:
        ct.delete_trail(Name=ghost)
    except ClientError as exc:
        undone = exc
    else:
        raise AssertionError(f"DeleteTrail removed {ghost!r}, a trail never made")
    assert undone.response["Error"]["Code"] == "TrailNotFoundException", undone.response["Error"]
    write_request_id = undone.response["ResponseMetadata"]["RequestId"]

    left = ctx.time_left()
    budget = _HISTORY_WAIT_S if left is None else max(5.0, min(_HISTORY_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    own = _own_record(ct, "GetTrailStatus", since, request_id, deadline)
    assert own["ReadOnly"] == "true", f"GetTrailStatus is listed with ReadOnly={own['ReadOnly']!r}"
    wrote = _own_record(ct, "DeleteTrail", since, write_request_id, deadline)
    assert wrote["ReadOnly"] == "false", f"DeleteTrail is listed with ReadOnly={wrote['ReadOnly']!r}"
    for record in (own, wrote):
        assert _UUID.fullmatch(record["EventId"]), (
            f"a {record['EventName']} EventId is not a lower-case UUID "
            f"({len(record['EventId'])} characters)"
        )

    start = own["EventTime"]
    end = start + datetime.timedelta(seconds=1)
    pause = _FIRST_PAUSE_S
    reads = _read_only_hits(ct, "true", start, end)
    # The ReadOnly index can list the record later than the EventName index did.
    while own["EventId"] not in reads and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        reads = _read_only_hits(ct, "true", start, end)
    assert own["EventId"] in reads, (
        f"ReadOnly=true over the record's own second matched {len(reads)} events, not this one"
    )
    assert set(reads.values()) == {"true"}, f"ReadOnly=true returned flags {set(reads.values())!r}"
    # Both records' seconds: "false" must list the write and, over the same span, not the read.
    span_start = min(start, wrote["EventTime"])
    span_end = max(start, wrote["EventTime"]) + datetime.timedelta(seconds=1)
    pause = _FIRST_PAUSE_S
    writes = _read_only_hits(ct, "false", span_start, span_end)
    while wrote["EventId"] not in writes and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        writes = _read_only_hits(ct, "false", span_start, span_end)
    assert wrote["EventId"] in writes, (
        f"ReadOnly=false over both records' seconds matched {len(writes)} events, not this one"
    )
    assert own["EventId"] not in writes, "ReadOnly=false matched this run's read-only record"
    assert set(writes.values()) <= {"false"}, f"ReadOnly=false returned flags {set(writes.values())!r}"

    for spelling in ("True", "TRUE", "False", "FALSE", " true", "false "):
        got = _refusal(
            lambda s=spelling: ct.lookup_events(
                StartTime=start,
                EndTime=end,
                LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": s}],
            )
        )
        assert got == ("InvalidLookupAttributesException", _BAD_VALUE), (
            f"ReadOnly={spelling!r} was refused with {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
