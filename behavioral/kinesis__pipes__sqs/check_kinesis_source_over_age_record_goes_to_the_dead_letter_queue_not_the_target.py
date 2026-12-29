"""kinesis-source-over-age-record-goes-to-the-dead-letter-queue-not-the-target."""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-over-age-record-goes-to-the-dead-letter-queue-not-the-target"
GROUP = "stream-source"
SERVICES = ["kinesis", "pipes", "sqs"]

_MAX_AGE_S = 180
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-kag-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NO_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn.endswith(f":{ctx.account}:{name}"), f"queue ARN does not end in this account and name: {arn}"
    return url, arn


def _new_stream(ctx, kinesis) -> str:
    name = ctx.unique_name("sim2real-xsvc-kag-stream-")
    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})

    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


def _new_role(ctx, iam, stream_arn: str, queue_arns: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-kag-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": stream_arn,
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                    "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:ListStreams"]},
        {"Effect": "Allow", "Resource": queue_arns, "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-to-queues", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-to-queues"),
                             "NoSuchEntity"))
    return arn


def _put(kinesis, stream: str, marker: str) -> dict:
    """PutRecord, retried while a stream that just reported ACTIVE still answers not found."""
    delay = 1.0
    for attempt in range(8):
        try:
            return kinesis.put_record(StreamName=stream, PartitionKey="k",
                                      Data=json.dumps({"marker": marker}).encode())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _arrival(ctx, kinesis, stream: str, put: dict) -> datetime:
    it = kinesis.get_shard_iterator(StreamName=stream, ShardId=put["ShardId"],
                                    ShardIteratorType="AT_SEQUENCE_NUMBER",
                                    StartingSequenceNumber=put["SequenceNumber"])["ShardIterator"]
    deadline = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        out = kinesis.get_records(ShardIterator=it, Limit=1)
        if out["Records"]:
            return out["Records"][0]["ApproximateArrivalTimestamp"]
        if time.monotonic() > deadline:
            raise AssertionError("a record just written could not be read back from its shard")
        it = out["NextShardIterator"]
        time.sleep(1)


def _delete_pipe(pipes, name: str, budget_s: float) -> None:
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still present {budget_s:.0f} s after its delete")
        time.sleep(2)


def _await_running(ctx, pipes, name: str) -> dict:
    deadline = time.monotonic() + min(300.0, _left(ctx) - 120.0)
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == "RUNNING":
            return desc
        if state.endswith("FAILED"):
            raise AssertionError(f"pipe reached {state}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {state} when its wait ran out")
        time.sleep(2)


def _drain(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               VisibilityTimeout=600).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _marker(record: dict) -> str:
    return json.loads(base64.b64decode(record["data"]))["marker"]


# timing:real-time — retention: 180 s https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-error-troubleshooting.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Kinesis-source pipe with a dead-letter queue sends a record older than its
    MaximumRecordAgeInSeconds to that queue without delivering it to the target, while a fresh
    record behind it in the same shard reaches the target.
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = _new_stream(ctx, kinesis)
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    target_url, target_arn = _new_queue(ctx, sqs, "target")
    dlq_url, dlq_arn = _new_queue(ctx, sqs, "dlq")
    role_arn = _new_role(ctx, iam, stream_arn, [target_arn, dlq_arn])

    stale = ctx.unique_name("stale-")
    stale_put = _put(kinesis, stream, stale)
    arrived = _arrival(ctx, kinesis, stream, stale_put)
    # The first record has to be older than the pipe's age limit before the pipe exists.
    while (datetime.now(timezone.utc) - arrived).total_seconds() < _MAX_AGE_S + 15:
        time.sleep(2)

    pipe = ctx.unique_name("sim2real-xsvc-kag-pipe-")
    ctx.on_cleanup(lambda: _delete_pipe(pipes, pipe, 40.0))
    pipes.create_pipe(Name=pipe, RoleArn=role_arn, Source=stream_arn, Target=target_arn,
                      SourceParameters={"KinesisStreamParameters": {
                          "StartingPosition": "TRIM_HORIZON", "BatchSize": 1,
                          "MaximumRecordAgeInSeconds": _MAX_AGE_S,
                          "DeadLetterConfig": {"Arn": dlq_arn}}},
                      Tags={"sim2real": CHECK})
    desc = _await_running(ctx, pipes, pipe)
    params = desc["SourceParameters"]["KinesisStreamParameters"]
    assert (params.get("MaximumRecordAgeInSeconds"), params.get("DeadLetterConfig")) == (
        _MAX_AGE_S, {"Arn": dlq_arn}), f"the pipe reads back source parameters {params!r}"

    fresh = ctx.unique_name("fresh-")
    fresh_put = _put(kinesis, stream, fresh)

    # The fresh record follows the stale one in the only shard, so its delivery means the
    # stale one has already been dealt with.
    delivered: list[dict] = []
    letters: list[dict] = []
    deadline = time.monotonic() + min(300.0, _left(ctx) - 150.0)
    while fresh not in {_marker(r) for r in delivered}:
        if time.monotonic() > deadline:
            letters.extend(_drain(sqs, dlq_url))
            starts = [(l.get("KinesisBatchInfo") or {}).get("startSequenceNumber") == fresh_put["SequenceNumber"]
                      for l in letters]
            raise AssertionError(f"the fresh record never reached the target; it received "
                                 f"{[_marker(r) for r in delivered]!r}, and {len(letters)} dead "
                                 f"letter(s) arrived, {sum(starts)} of them for the fresh record")
        delivered.extend(_drain(sqs, target_url))
    deadline = time.monotonic() + min(120.0, _left(ctx) - 150.0)
    while not letters:
        if time.monotonic() > deadline:
            raise AssertionError("the over-age record never reached the dead-letter queue")
        letters.extend(_drain(sqs, dlq_url))
    delivered.extend(_drain(sqs, target_url))

    markers = {_marker(r) for r in delivered}
    assert markers == {fresh}, (
        f"the target received markers {sorted(markers)!r}; only the fresh record may reach it")
    assert all(r["sequenceNumber"] == fresh_put["SequenceNumber"] for r in delivered), (
        "a target delivery carries a sequence number other than the fresh record's")

    batches = {(l.get("KinesisBatchInfo") or {}).get("startSequenceNumber") for l in letters}
    assert batches == {stale_put["SequenceNumber"]}, (
        f"dead letters start at sequence numbers {sorted(map(str, batches))!r}; expected only the "
        f"over-age record's")
    letter = letters[0]
    info = letter["KinesisBatchInfo"]
    got = (info.get("streamArn"), info.get("shardId"), info.get("endSequenceNumber"), info.get("batchSize"))
    want = (stream_arn, stale_put["ShardId"], stale_put["SequenceNumber"], 1)
    assert got == want, f"KinesisBatchInfo (stream, shard, end, size) was {got!r}, expected {want!r}"
    pipe_arn = desc["Arn"]
    assert letter.get("context") == {"partnerResourceArn": pipe_arn, "condition": "RecordAgeExceeded"}, (
        f"the dead letter's context was {letter.get('context')!r}, expected this pipe and "
        f"RecordAgeExceeded; whole letter {json.dumps(letter)[:1500]}")

    _delete_pipe(pipes, pipe, 120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
