"""invalid-trace-header-is-dropped-from-a-dead-letter-and-no-header-enters-the-event-body."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalid-trace-header-is-dropped-from-a-dead-letter-and-no-header-enters-the-event-body"
GROUP = "tracing"
SERVICES = ["events", "xray"]

_DEADLINE_S = 240.0
_ENVELOPE = {"version", "id", "detail-type", "source", "account", "time", "region", "resources",
             "detail"}


def _teardown(undo, *gone_codes: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _wire(ctx, events, logs, sqs) -> tuple[str, str, str]:
    """A bus whose one rule writes to a log group and dead-letters into a queue; returns bus, source, queue."""
    group = ctx.unique_name("sim2real-xsvc-trdrop-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    arns = [g["arn"] for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=group) for g in page["logGroups"] if g["logGroupName"] == group]
    assert len(arns) == 1, f"the new log group is listed {len(arns)} times"
    group_arn = arns[0].removesuffix(":*")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-trdrop-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-trdrop-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    source = f"sim2real.drop.{uuid.uuid4().hex[:10]}"
    rule = ctx.unique_name("sim2real-xsvc-trdrop-r-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    grant = {"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
             "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}
    logs.put_resource_policy(resourceArn=group_arn, policyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [dict(
            grant, Action=["logs:CreateLogStream", "logs:PutLogEvents"], Resource=f"{group_arn}:*")]}))

    def _revoke_group_grant() -> None:
        for pol in logs.describe_resource_policies(
                resourceArn=group_arn, policyScope="RESOURCE").get("resourcePolicies", []):
            logs.delete_resource_policy(resourceArn=group_arn, expectedRevisionId=pol["revisionId"])

    ctx.on_cleanup(_revoke_group_grant)
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [dict(grant, Action="sqs:SendMessage", Resource=queue_arn)]})})

    out = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "sink", "Arn": group_arn, "DeadLetterConfig": {"Arn": queue_arn},
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}}])
    assert out["FailedEntryCount"] == 0, f"PutTargets failed: {out['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
                             "ResourceNotFoundException"))
    return bus, source, queue_url


def _collect(sqs, queue_url: str, ids: set[str]) -> dict[str, dict]:
    got: dict[str, dict] = {}
    deadline = time.monotonic() + _DEADLINE_S
    while not ids <= got.keys():
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(ids - got.keys())} of {len(ids)} dead letters never arrived")
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageSystemAttributeNames=["All"])
        for m in resp.get("Messages", []):
            got[json.loads(m["Body"])["id"]] = m
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A trace header X-Ray refuses is dropped from the dead letter while the event is still processed,
    and no dead letter's body carries its header: it travels only as the AWSTraceHeader attribute.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-related-service-xray.html
    """
    events, logs = ctx.client("events"), ctx.client("logs")
    sqs, xray = ctx.client("sqs"), ctx.client("xray")
    bus, source, queue_url = _wire(ctx, events, logs, sqs)

    stamp = f"{int(time.time()):08x}"
    good_trace = f"1-{stamp}-{uuid.uuid4().hex[:24]}"
    bad_trace = f"1-{stamp}-{uuid.uuid4().hex[:23]}"  # 23 hex digits: one short of the format
    good_parent, bad_parent = uuid.uuid4().hex[:16], uuid.uuid4().hex[:16]

    now = time.time()
    seg = lambda tid, sid: json.dumps({"name": "sim2real-producer", "id": sid, "trace_id": tid,  # noqa: E731
                                       "start_time": now - 1, "end_time": now})
    written = xray.put_trace_segments(
        TraceSegmentDocuments=[seg(good_trace, good_parent), seg(bad_trace, bad_parent)])
    refused = {u["Id"]: (u.get("ErrorCode"), u.get("Message"))
               for u in written["UnprocessedTraceSegments"]}
    assert refused == {bad_parent: ("InvalidTraceId", "Invalid segment. ErrorCode: InvalidTraceId")}, (
        f"X-Ray's unprocessed segments were {refused!r}; expected only the short trace id refused")

    good_header = f"Root={good_trace};Parent={good_parent};Sampled=1"
    bad_header = f"Root={bad_trace};Parent={bad_parent};Sampled=1"
    # Timed 15 days back, so the log group refuses both and each is dead-lettered.
    old = datetime.now(timezone.utc) - timedelta(days=15)
    entry = lambda case, header: {"EventBusName": bus, "Source": source, "DetailType": "drop-probe",  # noqa: E731
                                  "Time": old, "Detail": json.dumps({"case": case}),
                                  "TraceHeader": header}
    sent = events.put_events(Entries=[entry("valid", good_header), entry("invalid", bad_header)])
    assert sent["FailedEntryCount"] == 0, (
        f"PutEvents refused an entry, so the invalid header was not just dropped: {sent['Entries']!r}")
    good_id, bad_id = (e["EventId"] for e in sent["Entries"])

    dead = _collect(sqs, queue_url, {good_id, bad_id})
    kept = dead[good_id]["Attributes"].get("AWSTraceHeader")
    assert kept == good_header, f"the valid header reached the dead letter as {kept!r}"
    dropped = dead[bad_id]["Attributes"].get("AWSTraceHeader")
    assert dropped is None, f"the invalid header was not dropped: AWSTraceHeader is {dropped!r}"

    for case, eid, trace in (("valid", good_id, good_trace), ("invalid", bad_id, bad_trace)):
        raw = dead[eid]["Body"]
        body = json.loads(raw)
        assert set(body) == _ENVELOPE, f"the {case} dead letter's body has keys {sorted(body)!r}"
        assert body["detail"] == {"case": case}, f"the {case} dead letter holds {body['detail']!r}"
        leaked = [t for t in (trace, "Root=", "TraceHeader", "X-Amzn-Trace-Id") if t in raw]
        assert leaked == [], f"the {case} dead letter's body carries trace text {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
