"""kinesis-source-maximum-retry-attempts-is-unset-until-given-and-an-update-without-it-drops-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-maximum-retry-attempts-is-unset-until-given-and-an-update-without-it-drops-it"
GROUP = "representation"
SERVICES = ["pipes"]

_TAG = {"sim2real": "kinesis-retry-default"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream and wait until Kinesis no longer knows it."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _open_stream(ctx, kinesis) -> str:
    name = ctx.unique_name("sim2real-krd-s-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    assert arn == f"arn:{arn.split(':')[1]}:kinesis:{ctx.region}:{ctx.account}:stream/{name}", (
        f"stream ARN has an unexpected form: {arn!r}"
    )
    return arn


def _role(ctx, iam, stream_arn: str, queue_arn: str) -> str:
    name = ctx.unique_name("sim2real-krd-r-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                        "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:SubscribeToShard"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected form: {arn!r}"
    )

    def _remove(n=name):
        try:
            iam.delete_role_policy(RoleName=n, PolicyName="stream-read")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=n)

    ctx.on_cleanup(_teardown(_remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stream-read", PolicyDocument=json.dumps(access))
    return arn


def _quiesce(pipes, name: str, budget_s: float = 180.0) -> dict:
    """Poll DescribePipe until the pipe rests in STOPPED; a failed state raises."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == "STOPPED":
            return desc
        if state.endswith("_FAILED"):
            raise AssertionError(f"pipe reached {state!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {state!r} after {budget_s}s")
        time.sleep(2.0)


def _remove_pipe(pipes, name: str) -> None:
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 180.0
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still listed 180s after DeletePipe")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Kinesis-source pipe created without MaximumRetryAttempts reports no bound, accepts -1 (infinite)
    and 3, and an UpdatePipe whose KinesisStreamParameters omit it drops the bound: the object is replaced whole.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream_arn = _open_stream(ctx, kinesis)
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-krd-q-"), tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:sim2real-krd-q-.+", queue_arn), (
        f"queue ARN has an unexpected form: {queue_arn!r}"
    )
    role_arn = _role(ctx, iam, stream_arn, queue_arn)
    # fixed-wait: IAM exposes no signal for when the new role's policy is in effect.
    time.sleep(10)

    name = ctx.unique_name("sim2real-krd-")
    for attempt in range(6):
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="STOPPED",
                SourceParameters={"KinesisStreamParameters": {"StartingPosition": "LATEST", "BatchSize": 5}},
                Tags=_TAG,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(lambda n=name: _remove_pipe(pipes, n))

    created = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert "MaximumRetryAttempts" not in created and "MaximumRecordAgeInSeconds" not in created, (
        f"a pipe created without retry or age bounds should report neither; got {created!r}"
    )
    assert created["BatchSize"] == 5, f"BatchSize sent as 5, stored {created!r}"

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 5, "MaximumRetryAttempts": 3}})
    bounded = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert bounded["MaximumRetryAttempts"] == 3, f"MaximumRetryAttempts updated to 3, stored {bounded!r}"

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 5, "MaximumRetryAttempts": -1}})
    infinite = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert infinite["MaximumRetryAttempts"] == -1, f"MaximumRetryAttempts updated to -1, stored {infinite!r}"

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 5, "MaximumRetryAttempts": 3}})
    again = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert again["MaximumRetryAttempts"] == 3, f"MaximumRetryAttempts updated back to 3, stored {again!r}"

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 7}})
    reset = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert reset["BatchSize"] == 7, f"BatchSize updated to 7, stored {reset!r}"
    assert "MaximumRetryAttempts" not in reset, (
        f"an update omitting MaximumRetryAttempts should drop the bound of 3 back to the default; got {reset!r}"
    )
    assert reset["StartingPosition"] == "LATEST", f"StartingPosition changed on update: {reset!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
