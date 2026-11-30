"""kinesis-target-partition-key-path-resolves-per-message-from-the-sqs-body."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-partition-key-path-resolves-per-message-from-the-sqs-body"
GROUP = "targets"
SERVICES = ["kinesis", "pipes", "sqs"]

_TENANTS = ("tenant-amber", "tenant-birch", "tenant-cedar")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on failure; only ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, cap_s: float):
    """A monotonic deadline at cap_s, kept 20 s inside the runner's remaining time."""
    return time.monotonic() + max(5.0, min(cap_s, ctx.time_left() - 20.0))


def _pipe_state(pipes, name: str) -> str:
    return pipes.describe_pipe(Name=name)["CurrentState"]


def _remove_pipe(pipes, name: str) -> None:
    """Delete the pipe once it is out of a transitional state, then wait until it is gone."""
    end = time.monotonic() + 50
    while _pipe_state(pipes, name) in {"CREATING", "STARTING", "STOPPING", "UPDATING"}:
        if time.monotonic() > end:
            raise AssertionError(f"pipe stayed {_pipe_state(pipes, name)!r}")
        time.sleep(2)
    pipes.delete_pipe(Name=name)
    while True:
        try:
            _pipe_state(pipes, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("pipe still described after its delete")
        time.sleep(2)


def _remove_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _read_shard(kin, stream: str, shard: str) -> list:
    """Every record on the shard from TRIM_HORIZON to the current tip."""
    iterator = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records: list = []
    for _ in range(20):
        out = kin.get_records(ShardIterator=iterator, Limit=1000)
        records.extend(out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest", 0) == 0:
            break
        iterator = out["NextShardIterator"]
    return records


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe whose Kinesis PartitionKey is the path $.body.tenant writes each queued message to
    the stream under the tenant value from that message's own JSON body.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-xsvc-pkpath-")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _remove_stream(kin, stream), "ResourceNotFoundException"))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-pkpath-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    described = kin.describe_stream(StreamName=stream)["StreamDescription"]
    stream_arn, shard = described["StreamARN"], described["Shards"][0]["ShardId"]

    role = ctx.unique_name("sim2real-xsvc-pkpath-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": queue_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["kinesis:PutRecord", "kinesis:PutRecords"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="relay", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="relay"), "NoSuchEntity"))

    pipe = ctx.unique_name("sim2real-xsvc-pkpath-")[:64]
    pipes.create_pipe(
        Name=pipe, RoleArn=role_arn, Source=queue_arn, Target=stream_arn,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 10}},
        TargetParameters={"KinesisStreamParameters": {"PartitionKey": "$.body.tenant"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _remove_pipe(pipes, pipe), "NotFoundException"))
    end = _until(ctx, 120)
    while (state := _pipe_state(pipes, pipe)) != "RUNNING":
        if state.endswith("FAILED") or time.monotonic() > end:
            raise AssertionError(f"the pipe reached {state!r}, not RUNNING")
        time.sleep(2)

    run_id = ctx.unique_name("run-")
    sent = sqs.send_message_batch(QueueUrl=queue_url, Entries=[
        {"Id": str(i), "MessageBody": json.dumps({"tenant": t, "run": run_id})}
        for i, t in enumerate(_TENANTS)])
    assert not sent.get("Failed"), f"SendMessageBatch failed entries: {sent.get('Failed')!r}"
    sent_ids = {e["MessageId"] for e in sent["Successful"]}

    end = _until(ctx, 150)
    while True:
        ours = [r for r in _read_shard(kin, stream, shard) if run_id.encode() in r["Data"]]
        if len(ours) >= len(_TENANTS) or time.monotonic() > end:
            break
        time.sleep(2)
    assert len(ours) == len(_TENANTS), (
        f"{len(ours)} record(s) reached the stream for {len(_TENANTS)} messages: {ours!r}")

    by_message = {}
    for record in ours:
        event = json.loads(record["Data"])
        body = json.loads(event["body"])
        assert record["PartitionKey"] == body["tenant"], (
            f"record for body {body!r} was keyed {record['PartitionKey']!r}")
        by_message[event["messageId"]] = record["PartitionKey"]
    assert set(by_message) == sent_ids, (
        f"records carried message ids {sorted(by_message)!r}, sent {sorted(sent_ids)!r}")
    assert sorted(by_message.values()) == sorted(_TENANTS), (
        f"partition keys were {sorted(by_message.values())!r}, expected {sorted(_TENANTS)!r}")

    end = _until(ctx, 60)
    while (left := sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
           ) != {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}:
        if time.monotonic() > end:
            raise AssertionError(f"the delivered messages stayed on the queue: {left!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
