"""dead-lettered-event-carries-its-trace-header-as-the-sqs-system-attribute."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-lettered-event-carries-its-trace-header-as-the-sqs-system-attribute"
GROUP = "tracing"
SERVICES = ["events", "xray"]

_WAIT_S = 240.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]}"


def _record_segment(xray, trace_id: str, name: str) -> str:
    """Write one closed segment for ``trace_id`` and return its id."""
    seg_id = uuid.uuid4().hex[:16]
    now = time.time()
    doc = {"name": name, "id": seg_id, "trace_id": trace_id,
           "start_time": now - 1, "end_time": now}
    out = xray.put_trace_segments(TraceSegmentDocuments=[json.dumps(doc)])
    assert out["UnprocessedTraceSegments"] == [], (
        f"the producer segment was not processed: {out['UnprocessedTraceSegments']!r}"
    )
    return seg_id


def _log_group(ctx, logs) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-evtrace-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    found = [g["arn"] for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=name) for g in page["logGroups"] if g["logGroupName"] == name]
    assert len(found) == 1, f"expected the new log group listed once, got {len(found)} entries"
    return name, found[0].removesuffix(":*")


def _queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-evtrace-dlq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _dead_letters(sqs, url: str, wanted: set[str]) -> dict[str, dict]:
    """Receive from the queue until every event id in ``wanted`` has arrived."""
    seen: dict[str, dict] = {}
    deadline = time.monotonic() + _WAIT_S
    while not wanted <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(wanted - set(seen))} expected dead letter(s) missing after {_WAIT_S}s; "
                f"{len(seen)} arrived")
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                       MessageSystemAttributeNames=["AWSTraceHeader"],
                                       MessageAttributeNames=["All"]).get("Messages", []):
            seen[json.loads(msg["Body"])["id"]] = msg
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


def _written(logs, group: str, event_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            for ev in page["events"]:
                doc = json.loads(ev["message"])
                if doc.get("id") == event_id:
                    return doc
        if time.monotonic() > deadline:
            raise AssertionError(f"the current-time event never reached the log group in {_WAIT_S}s")
        time.sleep(2)


def _trace_segments(xray, trace_id: str) -> list[dict]:
    deadline = time.monotonic() + _WAIT_S
    while True:
        traces = xray.batch_get_traces(TraceIds=[trace_id])["Traces"]
        segs = [json.loads(s["Document"]) for t in traces for s in t["Segments"]]
        if segs:
            return segs
        if time.monotonic() > deadline:
            raise AssertionError(f"X-Ray returned no segment for the dead letter's Root in {_WAIT_S}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An event that fails delivery reaches its dead-letter queue with the PutEvents trace header as
    the AWSTraceHeader system attribute, whose Root resolves in X-Ray to the producer's segment.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-related-service-xray.html
    """
    events, sqs = ctx.client("events"), ctx.client("sqs")
    logs, xray = ctx.client("logs"), ctx.client("xray")

    group, group_arn = _log_group(ctx, logs)
    dlq_url, dlq_arn = _queue(ctx, sqs)

    bus = ctx.unique_name("sim2real-xsvc-evtrace-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    source = f"sim2real.{uuid.uuid4().hex[:12]}"
    rule = ctx.unique_name("sim2real-xsvc-evtrace-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [source]}),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    logs.put_resource_policy(resourceArn=group_arn, policyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": f"{group_arn}:*",
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}))

    def _drop_group_policy() -> None:
        listed = logs.describe_resource_policies(resourceArn=group_arn, policyScope="RESOURCE")
        for pol in listed.get("resourcePolicies", []):
            logs.delete_resource_policy(resourceArn=group_arn, expectedRevisionId=pol["revisionId"])

    ctx.on_cleanup(_drop_group_policy)
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": dlq_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "logs", "Arn": group_arn, "DeadLetterConfig": {"Arn": dlq_arn},
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["logs"]),
                             "ResourceNotFoundException"))

    stale_trace, live_trace = _trace_id(), _trace_id()
    producer = ctx.unique_name("sim2real-producer-")
    stale_parent = _record_segment(xray, stale_trace, producer)
    live_parent = _record_segment(xray, live_trace, producer)
    stale_header = f"Root={stale_trace};Parent={stale_parent};Sampled=1"
    live_header = f"Root={live_trace};Parent={live_parent};Sampled=1"

    now = datetime.now(timezone.utc)
    # A log group refuses an event timed 15 days back, so that one is dead-lettered.
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "trace-probe", "Time": now,
         "Detail": json.dumps({"case": "live"}), "TraceHeader": live_header},
        {"EventBusName": bus, "Source": source, "DetailType": "trace-probe",
         "Time": now - timedelta(days=15),
         "Detail": json.dumps({"case": "stale"}), "TraceHeader": stale_header},
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed an entry: {sent['Entries']!r}"
    live_id, stale_id = sent["Entries"][0]["EventId"], sent["Entries"][1]["EventId"]

    written = _written(logs, group, live_id)
    assert written["detail"] == {"case": "live"}, f"the log group holds detail {written['detail']!r}"
    msg = _dead_letters(sqs, dlq_url, {stale_id})[stale_id]
    got_header = msg.get("Attributes", {}).get("AWSTraceHeader")
    assert got_header == stale_header, (
        f"the dead letter's AWSTraceHeader is {got_header!r}, expected the PutEvents header "
        f"{stale_header!r}")
    assert "ERROR_CODE" in msg.get("MessageAttributes", {}), (
        f"the dead letter carries no ERROR_CODE attribute, only "
        f"{sorted(msg.get('MessageAttributes', {}))!r}")

    root = dict(p.split("=", 1) for p in got_header.split(";"))["Root"]
    segs = _trace_segments(xray, root)
    assert [(s["id"], s["name"]) for s in segs] == [(stale_parent, producer)], (
        f"the dead letter's trace holds segments {[(s['id'], s['name']) for s in segs]!r}, "
        f"expected only the producer segment")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
