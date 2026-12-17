"""update-pipe-kinesis-maximum-record-age-below-sixty-seconds-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-kinesis-maximum-record-age-below-sixty-seconds-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_TAG = {"sim2real": "kinesis-record-age-floor"}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected UpdatePipe to be refused, it returned {result!r}")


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
    name = ctx.unique_name("sim2real-kra-s-")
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
    name = ctx.unique_name("sim2real-kra-r-")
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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePipe refuses a Kinesis source MaximumRecordAgeInSeconds of 59 while 60 is accepted;
    the refused update leaves the stored age as it was, and the same update with 60 then succeeds.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream_arn = _open_stream(ctx, kinesis)
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-kra-q-"), tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:sim2real-kra-q-.+", queue_arn), (
        f"queue ARN has an unexpected form: {queue_arn!r}"
    )
    role_arn = _role(ctx, iam, stream_arn, queue_arn)
    # fixed-wait: IAM exposes no signal for when the new role's policy is in effect.
    time.sleep(10)

    name = ctx.unique_name("sim2real-kra-")
    for attempt in range(6):
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="STOPPED",
                SourceParameters={"KinesisStreamParameters": {
                    "StartingPosition": "LATEST", "BatchSize": 5, "MaximumRecordAgeInSeconds": 120}},
                Tags=_TAG,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(lambda n=name: _remove_pipe(pipes, n))
    start = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert start["MaximumRecordAgeInSeconds"] == 120, f"age sent as 120, stored {start!r}"

    got = _refusal(lambda: pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 5, "MaximumRecordAgeInSeconds": 59}}))
    expected = json.dumps({"ValidationErrorFields": [{
        "Name": "MaximumRecordAgeInSeconds",
        "Message": "MaximumRecordAgeInSeconds must be either -1 (forever) or between 60 and 604800 (inclusive)",
    }]}, separators=(",", ":"))
    assert got == ("ValidationException", expected), f"refusal of a 59 s record age: {got!r}"
    held = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert held["MaximumRecordAgeInSeconds"] == 120, f"the refused update changed the stored age: {held!r}"

    pipes.update_pipe(Name=name, RoleArn=role_arn, SourceParameters={
        "KinesisStreamParameters": {"BatchSize": 5, "MaximumRecordAgeInSeconds": 60}})
    floor = _quiesce(pipes, name)["SourceParameters"]["KinesisStreamParameters"]
    assert floor["MaximumRecordAgeInSeconds"] == 60, f"age updated to 60, stored {floor!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
