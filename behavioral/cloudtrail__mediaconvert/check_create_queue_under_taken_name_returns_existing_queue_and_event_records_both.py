"""create-queue-under-taken-name-returns-existing-queue-and-event-records-both."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-under-taken-name-returns-existing-queue-and-event-records-both"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "mediaconvert"]

# Event history delivers a management event within about 5 to 15 minutes; this is the ceiling.
_HISTORY_BUDGET_S = 1200
# LookupEvents allows two requests per second per account and Region, so polls back off.
_PAUSE_CAP_S = 30
_TRAIL_SLOW = ("ThrottlingException", "Throttling")


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _undo


def _by_description(ct, since, queue):
    """``{description: [record]}`` of CreateQueue records in event history naming ``queue``."""
    found = {}
    delivered = set()
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateQueue"}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record["eventID"] in delivered:
                    continue  # event history can hand the same event over twice
                delivered.add(record["eventID"])
                asked = record.get("requestParameters") or {}
                if asked.get("name") == queue:
                    found.setdefault(asked.get("description"), []).append(record)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _TRAIL_SLOW:
            raise
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A second CreateQueue under a taken name is accepted and answers the existing queue unchanged;
    event history records both calls as CreateQueue, each with its own settings and the same ARN.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/logging-using-cloudtrail.html
    """
    mc = ctx.client("mediaconvert")
    ct = ctx.client("cloudtrail")
    queue = ctx.unique_name("sim2real-xsvc-mcdup-")
    first, second = f"first claim on {queue}", f"second claim on {queue}"
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    made = mc.create_queue(Name=queue, Description=first, Status="PAUSED",
                           Tags={"sim2real": CHECK})["Queue"]
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=queue), "NotFoundException"))
    assert (made["Name"], made["Description"]) == (queue, first), (
        f"CreateQueue answered description {made['Description']!r}"
    )

    again = mc.create_queue(Name=queue, Description=second, Status="ACTIVE",
                            Tags={"sim2real": CHECK})["Queue"]
    seen = (again["Arn"] == made["Arn"], again["Description"], again["Status"])
    assert seen == (True, first, "PAUSED"), (
        f"a CreateQueue under a taken name answered ARN match {seen[0]!r}, description "
        f"{seen[1]!r}, status {seen[2]!r}"
    )
    kept = mc.get_queue(Name=queue)["Queue"]
    assert (kept["Description"], kept["Status"], kept["Arn"]) == (first, "PAUSED", made["Arn"]), (
        f"after the refusal GetQueue reads description {kept['Description']!r}, status "
        f"{kept['Status']!r}"
    )

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - 120))
    pause = 2
    records = _by_description(ct, since, queue)
    while not (first in records and second in records):
        assert time.monotonic() < deadline, (
            f"within {_HISTORY_BUDGET_S} s event history held CreateQueue records for "
            f"{len(records)} of the 2 calls"
        )
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_CAP_S)
        records = _by_description(ct, since, queue)

    firsts, seconds = records[first], records[second]
    assert (len(firsts), len(seconds)) == (1, 1), (
        f"two calls produced {len(firsts)} and {len(seconds)} records"
    )
    for record, status in ((firsts[0], "PAUSED"), (seconds[0], "ACTIVE")):
        view = (record["eventSource"], record["eventName"], record["readOnly"],
                record.get("errorCode"), record["requestParameters"].get("status"))
        assert view == ("mediaconvert.amazonaws.com", "CreateQueue", False, None, status), (
            f"a CreateQueue record reads {view!r}"
        )
        answered = (record.get("responseElements") or {}).get("queue") or {}
        got = (answered.get("arn") == made["Arn"], answered.get("description"),
               answered.get("status"))
        assert got == (True, first, "PAUSED"), (
            f"the record sent with status {status!r} answers ARN match {got[0]!r}, description "
            f"{got[1]!r}, status {got[2]!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
