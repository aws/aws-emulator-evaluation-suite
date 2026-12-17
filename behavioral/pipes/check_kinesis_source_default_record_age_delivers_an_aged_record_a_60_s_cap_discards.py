"""kinesis-source-default-record-age-delivers-an-aged-record-a-60-s-cap-discards."""
from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-default-record-age-delivers-an-aged-record-a-60-s-cap-discards"
GROUP = "stream-source"
SERVICES = ["pipes"]

_AGE_CAP_S = 60
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _gone(undo, *missing: str):
    """Teardown that raises unless ``undo`` succeeds or answers one of ``missing``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-kra-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), arn
    return url, arn


def _stream(ctx, kinesis) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-kra-stream-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})

    def drop() -> None:
        _gone(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(drop)
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} stayed {summary['StreamStatus']!r}")
        time.sleep(2)
    arn = summary["StreamARN"]
    assert re.fullmatch(rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn), arn
    return name, arn


def _role(ctx, iam, stream_arn: str, queue_arns: list[str]) -> str:
    name = ctx.unique_name("sim2real-kra-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-to-queues"), "NoSuchEntity")()
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="stream-to-queues", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                        "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:SubscribeToShard"]},
            {"Effect": "Allow", "Resource": "*", "Action": "kinesis:ListStreams"},
            {"Effect": "Allow", "Resource": queue_arns, "Action": "sqs:SendMessage"},
        ],
    }))
    return arn


def _delete_pipes(pipes, names: list[str], budget_s: float) -> None:
    """Issue every DeletePipe first, then poll until each one answers NotFound."""
    pending = set(names)
    issued: set[str] = set()
    deadline = time.monotonic() + budget_s
    while pending:
        for n in sorted(pending):
            try:
                if n not in issued:
                    pipes.delete_pipe(Name=n)
                    issued.add(n)
                pipes.describe_pipe(Name=n)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    pending.discard(n)
                elif code != "ConflictException":
                    raise
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"pipes {sorted(pending)} still present {budget_s:.0f} s after DeletePipe")
        if pending:
            time.sleep(2)


def _create_pipe(pipes, **kwargs) -> None:
    """CreatePipe, retried with backoff while the new role is not yet assumable by the service."""
    delay = 1.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _running(ctx, pipes, name: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"pipe {name} stayed {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        time.sleep(2)


def _take(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _marker_of(record: dict) -> str:
    return json.loads(base64.b64decode(record["data"]))["marker"]


# timing:real-time — retention: 60 s https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Kinesis source left at the default MaximumRecordAgeInSeconds (-1, no limit) delivers a record
    older than 60 s, while a twin pipe capped at 60 s never delivers that same record.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream_name, stream_arn = _stream(ctx, kinesis)
    open_url, open_arn = _queue(ctx, sqs, "open")
    capped_url, capped_arn = _queue(ctx, sqs, "capped")
    role_arn = _role(ctx, iam, stream_arn, [open_arn, capped_arn])

    marker = ctx.unique_name("aged-")
    # A stream that just reported ACTIVE can still answer the first write as not found.
    delay = 1.0
    for attempt in range(8):
        try:
            put = kinesis.put_record(StreamName=stream_name, PartitionKey="p",
                                     Data=json.dumps({"marker": marker}).encode())
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    shard = put["ShardId"]
    it = kinesis.get_shard_iterator(StreamName=stream_name, ShardId=shard,
                                    ShardIteratorType="AT_SEQUENCE_NUMBER",
                                    StartingSequenceNumber=put["SequenceNumber"])["ShardIterator"]
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while True:
        out = kinesis.get_records(ShardIterator=it, Limit=1)
        if out["Records"]:
            arrived = out["Records"][0]["ApproximateArrivalTimestamp"]
            break
        if time.monotonic() > deadline:
            raise AssertionError("the record just written was not readable from its shard")
        it = out["NextShardIterator"]
        time.sleep(1)

    # The record must be older than the cap before either pipe can read it.
    while (datetime.now(timezone.utc) - arrived).total_seconds() < _AGE_CAP_S + 15:
        time.sleep(2)

    open_pipe = ctx.unique_name("sim2real-kra-open-")
    capped_pipe = ctx.unique_name("sim2real-kra-capped-")
    ctx.on_cleanup(lambda: _delete_pipes(pipes, [open_pipe, capped_pipe], 45.0))
    stream_params = {"StartingPosition": "TRIM_HORIZON", "BatchSize": 1}
    _create_pipe(pipes, Name=open_pipe, RoleArn=role_arn, Source=stream_arn, Target=open_arn,
                 SourceParameters={"KinesisStreamParameters": stream_params}, Tags={"sim2real": CHECK})
    _create_pipe(pipes, Name=capped_pipe, RoleArn=role_arn, Source=stream_arn, Target=capped_arn,
                 SourceParameters={"KinesisStreamParameters": {**stream_params,
                                                               "MaximumRecordAgeInSeconds": _AGE_CAP_S}},
                 Tags={"sim2real": CHECK})
    _running(ctx, pipes, open_pipe)
    capped_desc = _running(ctx, pipes, capped_pipe)

    capped_age = capped_desc["SourceParameters"]["KinesisStreamParameters"].get("MaximumRecordAgeInSeconds")
    assert capped_age == _AGE_CAP_S, f"the capped pipe reads back {capped_age!r}, expected {_AGE_CAP_S}"

    start = time.monotonic()
    deadline = start + _cap(ctx, 240.0)
    delivered: list[dict] = []
    while not delivered:
        if time.monotonic() > deadline:
            raise AssertionError("the default-age pipe never delivered the aged record")
        delivered = _take(sqs, open_url)
    latency = time.monotonic() - start
    assert [_marker_of(r) for r in delivered] == [marker], (
        f"default-age pipe delivered markers {[_marker_of(r) for r in delivered]!r}, expected [{marker!r}]"
    )
    assert delivered[0]["eventSourceARN"] == stream_arn, (
        f"delivered record names source {delivered[0].get('eventSourceARN')!r}"
    )

    leaked: list[dict] = []
    hold_until = time.monotonic() + max(20.0, 3 * latency)
    while time.monotonic() < hold_until:
        leaked.extend(_take(sqs, capped_url))
    assert leaked == [], (
        f"the {_AGE_CAP_S} s-capped pipe delivered {len(leaked)} record(s) older than its cap: "
        f"{[_marker_of(r) for r in leaked]!r}"
    )

    _delete_pipes(pipes, [open_pipe, capped_pipe], 170.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
