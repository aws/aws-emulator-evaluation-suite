"""kinesis-source-parallelization-factor-above-ten-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-parallelization-factor-above-ten-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_TAG = {"sim2real": CHECK}
_LIMIT = 10
_OVER_MAX = f"[numeric instance is greater than the required maximum (maximum: {_LIMIT}, found: {_LIMIT + 1})]"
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


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _wait(what: str, probe, budget_s: float):
    """Poll ``probe`` (read first, 2 s apart) until it returns something truthy."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _no_pipe(pipes, name: str) -> bool:
    try:
        pipes.describe_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _delete_pipe(pipes, name: str) -> None:
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    _wait(f"pipe {name} to be deleted", lambda: _no_pipe(pipes, name), 50)


def _delete_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


def _stopped(pipes, name: str) -> dict:
    desc = pipes.describe_pipe(Name=name)
    if desc["CurrentState"].endswith("FAILED"):
        raise AssertionError(f"pipe reached {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
    return desc if desc["CurrentState"] == "STOPPED" else {}


def _factor(desc: dict):
    return desc["SourceParameters"]["KinesisStreamParameters"].get("ParallelizationFactor")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Kinesis source's ParallelizationFactor tops out at 10: 11 is refused on create and on
    update, leaving no pipe and the stored 10 unchanged, while 10 itself is accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceKinesisStreamParameters.html
    """
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-pipes-pf-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=dict(_TAG))
    ctx.on_cleanup(lambda: _delete_stream(kinesis, stream))
    stream_arn = _wait(
        "the stream to become ACTIVE",
        lambda: (lambda s: s["StreamARN"] if s["StreamStatus"] == "ACTIVE" else None)(
            kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]),
        _cap(ctx, 180.0),
    )

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-pipes-pf-q-"), tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-pipes-pf-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-stream", PolicyDocument=json.dumps({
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-stream"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pipes-pf-")

    def create(factor: int) -> dict:
        return pipes.create_pipe(
            Name=name, RoleArn=role_arn, Source=stream_arn, Target=queue_arn, DesiredState="STOPPED",
            SourceParameters={"KinesisStreamParameters": {
                "StartingPosition": "TRIM_HORIZON", "ParallelizationFactor": factor,
            }},
            Tags=dict(_TAG),
        )

    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))
    over = _refusal(lambda: create(11))
    assert over == ("ValidationException", _OVER_MAX), f"CreatePipe with factor 11 was refused with {over!r}"
    assert _no_pipe(pipes, name), "the refused CreatePipe still left a pipe under that name"

    # The legal neighbour; it also rides out IAM propagation of the new role, bounded.
    for attempt in range(10):
        try:
            create(10)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    desc = _wait("the pipe to settle STOPPED", lambda: _stopped(pipes, name), _cap(ctx, 240.0))
    assert _factor(desc) == 10, f"factor 10 read back as {_factor(desc)!r}"

    upd = _refusal(lambda: pipes.update_pipe(
        Name=name, RoleArn=role_arn,
        SourceParameters={"KinesisStreamParameters": {"ParallelizationFactor": 11}},
    ))
    assert upd == ("ValidationException", _OVER_MAX), f"UpdatePipe with factor 11 was refused with {upd!r}"
    after = pipes.describe_pipe(Name=name)
    kept = (after["CurrentState"], _factor(after))
    assert kept == ("STOPPED", 10), f"after the refused update the pipe reads (state, factor) {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
