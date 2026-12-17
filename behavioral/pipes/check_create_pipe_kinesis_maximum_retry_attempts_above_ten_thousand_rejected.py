"""create-pipe-kinesis-maximum-retry-attempts-above-ten-thousand-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-kinesis-maximum-retry-attempts-above-ten-thousand-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_TAG = {"sim2real": "kinesis-retry-bound"}
_LIMIT = 10000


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
    raise AssertionError(f"expected CreatePipe to be refused, it returned {result!r}")


def _stream_gone(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _pipe_gone(pipes, name: str) -> None:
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
            raise AssertionError(f"pipe {name!r} still present 180s after DeletePipe")
        time.sleep(2.0)


def _stopped(pipes, name: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "STOPPED":
            return desc
        if desc["CurrentState"].endswith("_FAILED"):
            raise AssertionError(f"pipe reached {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} after {budget_s}s")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePipe accepts a Kinesis source MaximumRetryAttempts of 10000 and refuses 10001 with a
    ValidationException, creating no pipe for the refused request.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-krb-s-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(lambda n=stream: _stream_gone(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
                        stream_arn), f"stream ARN has an unexpected form: {stream_arn!r}"

    queue_name = ctx.unique_name("sim2real-krb-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}",
                        queue_arn), f"queue ARN has an unexpected form: {queue_arn!r}"

    role_name = ctx.unique_name("sim2real-krb-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}"
    )

    def _drop_role(n=role_name):
        try:
            iam.delete_role_policy(RoleName=n, PolicyName="read-stream")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=n)

    ctx.on_cleanup(_teardown(_drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="read-stream", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                        "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:SubscribeToShard"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ],
    }))
    # fixed-wait: IAM exposes no signal for when the new role's policy is in effect.
    time.sleep(10)

    def _request(name: str, retries: int) -> dict:
        return dict(
            Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="STOPPED",
            SourceParameters={"KinesisStreamParameters": {
                "StartingPosition": "LATEST", "BatchSize": 5, "MaximumRetryAttempts": retries}},
            Tags=_TAG,
        )

    at_limit = ctx.unique_name("sim2real-krb-ok-")
    for attempt in range(6):
        try:
            pipes.create_pipe(**_request(at_limit, _LIMIT))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(lambda n=at_limit: _pipe_gone(pipes, n))
    kept = _stopped(pipes, at_limit)["SourceParameters"]["KinesisStreamParameters"]
    assert kept["MaximumRetryAttempts"] == _LIMIT, f"MaximumRetryAttempts sent as {_LIMIT}, stored {kept!r}"

    over = ctx.unique_name("sim2real-krb-no-")
    ctx.on_cleanup(lambda n=over: _pipe_gone(pipes, n))
    got = _refusal(lambda: pipes.create_pipe(**_request(over, _LIMIT + 1)))
    assert got == (
        "ValidationException",
        f"[numeric instance is greater than the required maximum (maximum: {_LIMIT}, found: {_LIMIT + 1})]",
    ), f"refusal of {_LIMIT + 1} retries: {got!r}"

    missing = _refusal(lambda: pipes.describe_pipe(Name=over))
    assert missing == ("NotFoundException", f"Pipe {over} does not exist."), (
        f"the refused pipe should not exist: {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
