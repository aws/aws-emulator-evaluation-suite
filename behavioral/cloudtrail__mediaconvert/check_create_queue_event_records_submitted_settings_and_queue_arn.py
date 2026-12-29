"""create-queue-event-records-submitted-settings-and-queue-arn."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-event-records-submitted-settings-and-queue-arn"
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


def _queue_records(ct, since, queue):
    """CreateQueue records in event history whose request names ``queue``."""
    hits = []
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
                if record.get("eventSource") != "mediaconvert.amazonaws.com":
                    continue
                if (record.get("requestParameters") or {}).get("name") == queue:
                    hits.append(record)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _TRAIL_SLOW:
            raise
    return hits


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A CreateQueue call's event history record carries the submitted queue settings under
    requestParameters and the new queue's ARN under responseElements, for audit tooling to read.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/logging-using-cloudtrail.html
    """
    mc = ctx.client("mediaconvert")
    ct = ctx.client("cloudtrail")
    queue = ctx.unique_name("sim2real-xsvc-mcq-")
    blurb = f"holding queue for {queue}"
    labels = {"sim2real": CHECK, "team": "audit-trail"}
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    made = mc.create_queue(Name=queue, Description=blurb, Status="PAUSED", Tags=labels)["Queue"]
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=queue), "NotFoundException"))
    arn = made["Arn"]
    shape = rf"arn:aws[a-z-]*:mediaconvert:{re.escape(ctx.region)}:{ctx.account}:queues/{queue}"
    assert re.fullmatch(shape, arn), f"CreateQueue answered an ARN of an unexpected shape: {arn!r}"
    read = mc.get_queue(Name=queue)["Queue"]
    assert (read["Arn"], read["Description"], read["Status"]) == (arn, blurb, "PAUSED"), (
        f"GetQueue reads description {read['Description']!r}, status {read['Status']!r}, "
        f"ARN match {read['Arn'] == arn!r}"
    )

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - 120))
    pause = 2
    records = _queue_records(ct, since, queue)
    while not records:
        assert time.monotonic() < deadline, (
            f"event history held no CreateQueue record naming the queue within "
            f"{_HISTORY_BUDGET_S} s"
        )
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_CAP_S)
        records = _queue_records(ct, since, queue)

    assert len(records) == 1, f"one CreateQueue call produced {len(records)} records"
    record = records[0]
    head = (record["eventName"], record["readOnly"], record.get("errorCode"),
            record["recipientAccountId"] == ctx.account, record["awsRegion"])
    assert head == ("CreateQueue", False, None, True, ctx.region), (
        f"the record reads name {head[0]!r}, readOnly {head[1]!r}, errorCode {head[2]!r}, "
        f"own account {head[3]!r}, region {head[4]!r}"
    )
    asked = record["requestParameters"]
    sent = (asked.get("name"), asked.get("description"), asked.get("status"), asked.get("tags"))
    assert sent == (queue, blurb, "PAUSED", labels), (
        f"requestParameters carry description {sent[1]!r}, status {sent[2]!r}, tags {sent[3]!r}"
    )
    answered = (record.get("responseElements") or {}).get("queue") or {}
    got = (answered.get("arn") == arn, answered.get("name"), answered.get("status"))
    assert got == (True, queue, "PAUSED"), (
        f"responseElements.queue reads ARN match {got[0]!r}, name match {got[1] == queue!r}, "
        f"status {got[2]!r}; members {sorted(answered)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
