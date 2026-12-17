"""kinesis-source-parallelization-factor-reads-back-only-once-an-update-sets-it."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-parallelization-factor-reads-back-only-once-an-update-sets-it"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _until(what: str, probe, budget_s: float):
    """Poll ``probe`` (read first, 2 s apart) until it returns something truthy."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream; nothing deleted after it depends on it, so no wait follows."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


def _pipe_gone(pipes, name: str) -> None:
    """Delete the pipe and wait until DescribePipe no longer finds it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _until(f"pipe {name} to be deleted", gone, 50)


def _running(pipes, name: str) -> dict:
    state = pipes.describe_pipe(Name=name)
    if state["CurrentState"].endswith("FAILED"):
        raise AssertionError(f"pipe reached {state['CurrentState']!r}: {state.get('StateReason')!r}")
    return state if state["CurrentState"] == "RUNNING" else {}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis-sourced pipe created without ParallelizationFactor omits it on read; an update
    setting it to 1 reads back 1 with the other source fields kept, and records flow both times.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-pipes-par-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=dict(_TAG))
    ctx.on_cleanup(lambda: _drop_stream(kinesis, stream))
    summary = _until(
        "the stream to become ACTIVE",
        lambda: (lambda s: s if s["StreamStatus"] == "ACTIVE" else None)(
            kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]),
        _cap(ctx, 180.0),
    )
    stream_arn = summary["StreamARN"]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-pipes-par-q-"), tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-pipes-par-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stream-to-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn, "Action": [
                "kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:SubscribeToShard",
            ]},
            {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-to-queue"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pipes-par-")
    create = dict(
        Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="RUNNING",
        SourceParameters={"KinesisStreamParameters": {"StartingPosition": "TRIM_HORIZON", "BatchSize": 1}},
        Tags=dict(_TAG),
    )
    # A new role is refused as unassumable until IAM propagates it; retry that alone, bounded.
    for attempt in range(10):
        try:
            pipes.create_pipe(**create)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _pipe_gone(pipes, name))

    described = _until("the pipe to reach RUNNING", lambda: _running(pipes, name), _cap(ctx, 300.0))
    params = described["SourceParameters"]["KinesisStreamParameters"]
    assert "ParallelizationFactor" not in params, (
        f"a pipe created without ParallelizationFactor reads back {params!r}"
    )
    assert params.get("BatchSize") == 1, f"BatchSize read back as {params.get('BatchSize')!r}, expected 1"
    _moves_a_record(ctx, kinesis, sqs, stream, stream_arn, url)

    pipes.update_pipe(Name=name, RoleArn=role_arn, DesiredState="RUNNING",
                      SourceParameters={"KinesisStreamParameters": {"ParallelizationFactor": 1}})
    # Poll until the read shows the update, so a read from before it took effect is not graded.
    described = _until(
        "the updated pipe to reach RUNNING with ParallelizationFactor set",
        lambda: (lambda d: d if "ParallelizationFactor" in d.get("SourceParameters", {}).get(
            "KinesisStreamParameters", {}) else {})(_running(pipes, name)),
        _cap(ctx, 600.0),
    )
    params = described["SourceParameters"]["KinesisStreamParameters"]
    assert params.get("ParallelizationFactor") == 1, (
        f"after setting ParallelizationFactor=1 the pipe reads back {params!r}"
    )
    assert params.get("BatchSize") == 1, f"the update dropped BatchSize: {params!r}"
    assert params.get("StartingPosition") == "TRIM_HORIZON", f"the update dropped StartingPosition: {params!r}"
    _moves_a_record(ctx, kinesis, sqs, stream, stream_arn, url)


def _moves_a_record(ctx, kinesis, sqs, stream: str, stream_arn: str, url: str) -> None:
    """Put one record and wait for the queue target to receive it with its stream metadata."""
    marker = f"par-{uuid.uuid4().hex}"
    put = kinesis.put_record(StreamName=stream, Data=marker.encode(), PartitionKey="p")

    def delivered():
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=5).get("Messages", []):
            record = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if base64.b64decode(record["data"]).decode() == marker:
                return record
        return None

    record = _until("the stream record to reach the queue", delivered, _cap(ctx, 240.0))
    assert record.get("sequenceNumber") == put["SequenceNumber"], (
        "the delivered record's sequenceNumber is not the one PutRecord returned"
    )
    assert record.get("partitionKey") == "p", f"partitionKey arrived as {record.get('partitionKey')!r}"
    assert record.get("eventSourceARN") == stream_arn, "eventSourceARN does not name the source stream"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
