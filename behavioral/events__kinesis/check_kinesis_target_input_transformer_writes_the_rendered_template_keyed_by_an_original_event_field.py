"""kinesis-target-input-transformer-writes-the-rendered-template-keyed-by-an-original-event-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-input-transformer-writes-the-rendered-template-keyed-by-an-original-event-field"
GROUP = "eventing"
SERVICES = ["events", "kinesis"]

_TAG = {"Key": "sim2real", "Value": "kinesis-input-transformer"}
_DETAIL_TYPE = "transformer.keyed"
_ROLE_CAUSES = {"FAILED_TO_ASSUME_ROLE", "NO_PERMISSIONS"}


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until(read, ready, what, budget_s):
    """Poll ``read`` every 2 s until ``ready`` holds on its result; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _stream(ctx, kinesis):
    """A one-shard stream of the check's own, ACTIVE, with its ARN."""
    name = ctx.unique_name("sim2real-xsvc-itx-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _until(
        lambda: kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", "the stream becoming ACTIVE", 180)
    return name, summary["StreamARN"]


def _put_record_role(ctx, iam, stream_arn):
    """A role only EventBridge in this account may assume, allowed to put records on one stream."""
    name = ctx.unique_name("sim2real-xsvc-itx-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["kinesis:PutRecord", "kinesis:PutRecords"],
            "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-record"), "NoSuchEntity"))
    return arn


def _dead_letter_queue(ctx, sqs, rule_arn):
    """A queue that receives this rule's undeliverable events, so a failed delivery is visible."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-itx-dlq-"),
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    return url, arn


def _attr(message, name):
    """One string message attribute EventBridge sets on a dead-lettered event, or None."""
    return message.get("MessageAttributes", {}).get(name, {}).get("StringValue")


def _listed_shards(kinesis, stream):
    """The stream's shards, or none while ListShards does not yet find a just-created stream."""
    try:
        return kinesis.list_shards(StreamName=stream)["Shards"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []


def _read_until(kinesis, sqs, stream, dlq_url, send, enough, budget_s=150):
    """Send, then read the stream from its start until ``enough(records)`` or the deadline.

    A dead-lettered role cause (the new role or its policy not yet visible to EventBridge) resends;
    any other dead-letter cause fails the check, and the deadline failure names every cause seen.
    """
    shard = _until(lambda: _listed_shards(kinesis, stream), bool,
                   "ListShards finding the new stream", 60)[0]["ShardId"]
    iterator = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records, seen, resends, reads = [], set(), 0, 0
    send()
    deadline = time.monotonic() + budget_s
    while True:
        batch = kinesis.get_records(ShardIterator=iterator, Limit=100)
        records.extend(batch["Records"])
        iterator = batch["NextShardIterator"]
        if enough(records):
            return records
        reads += 1
        if reads % 3 == 0:
            dead = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10,
                                       MessageAttributeNames=["All"]).get("Messages", [])
            causes = {(_attr(m, "ERROR_CODE"), _attr(m, "ERROR_MESSAGE")) for m in dead}
            for m in dead:
                sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=m["ReceiptHandle"])
            assert {c for c, _ in causes} <= _ROLE_CAUSES, (
                f"EventBridge dead-lettered the delivery: {sorted(map(str, causes))!r}")
            seen |= causes
            if causes and resends < 10:
                resends += 1
                send()
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the stream held {len(records)} record(s) after {budget_s}s, not the expected ones: "
                f"{[(r['PartitionKey'], r['Data'][:200]) for r in records]!r}; "
                f"dead-lettered causes {sorted(map(str, seen))!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis target with an InputTransformer writes exactly the rendered template as record data,
    while its PartitionKeyPath still selects from the original event a field the template drops.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_KinesisParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html
    """
    ev = ctx.client("events")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    stream, stream_arn = _stream(ctx, kinesis)
    role_arn = _put_record_role(ctx, iam, stream_arn)

    bus = ctx.unique_name("sim2real-xsvc-itx-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    source = ctx.unique_name("sim2real.itx.")
    rule = f"{bus}-r"
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=[_TAG],
                           EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    dlq_url, dlq_arn = _dead_letter_queue(ctx, sqs, rule_arn)

    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "stream", "Arn": stream_arn, "RoleArn": role_arn,
        "DeadLetterConfig": {"Arn": dlq_arn},
        "KinesisParameters": {"PartitionKeyPath": "$.detail.shard_key"},
        "InputTransformer": {
            "InputPathsMap": {"note": "$.detail.note", "kind": "$.detail-type"},
            "InputTemplate": '{"carried": <note>, "type": <kind>, "fixed": "rendered"}',
        },
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["stream"]),
        "ResourceNotFoundException"))

    shard_key = ctx.unique_name("key-")
    note = ctx.unique_name("note-")
    detail = {"shard_key": shard_key, "note": note}

    def send():
        out = ev.put_events(Entries=[{"EventBusName": bus, "Source": source,
                                      "DetailType": _DETAIL_TYPE, "Detail": json.dumps(detail)}])
        assert out["FailedEntryCount"] == 0, f"PutEvents rejected the entry: {out['Entries']!r}"

    records = _read_until(kinesis, sqs, stream, dlq_url, send, lambda rs: len(rs) >= 1)

    want = {"carried": note, "type": _DETAIL_TYPE, "fixed": "rendered"}
    for rec in records:
        body = json.loads(rec["Data"])
        assert body == want, f"record data is {body!r}, expected exactly the rendered {want!r}"
        assert rec["PartitionKey"] == json.dumps(shard_key), (
            f"record partition key is {rec['PartitionKey']!r}; expected the original event's "
            f"detail.shard_key JSON-encoded, {json.dumps(shard_key)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
