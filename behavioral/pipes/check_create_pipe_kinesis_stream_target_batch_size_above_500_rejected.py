"""create-pipe-kinesis-stream-target-batch-size-above-500-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-kinesis-stream-target-batch-size-above-500-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_OWNER = {"sim2real": CHECK}
_WINDOW_S = 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePipe refuses an SQS-source BatchSize of 501 into a Kinesis stream target, the target's
    batch cap of 500, with a ValidationException and no pipe; BatchSize 500 is accepted and kept.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    pipes = ctx.client("pipes")
    queue_arn = _own_queue(ctx)
    stream_arn = _own_stream(ctx)
    role_arn = _pipe_role(ctx, queue_arn, {"Effect": "Allow", "Action": ["kinesis:PutRecord", "kinesis:PutRecords"],
                                           "Resource": stream_arn})
    wiring = {
        "RoleArn": role_arn,
        "Source": queue_arn,
        "Target": stream_arn,
        "TargetParameters": {"KinesisStreamParameters": {"PartitionKey": "cap-probe"}},
        "DesiredState": "STOPPED",
        "Tags": dict(_OWNER),
    }

    at_cap = ctx.unique_name("sim2real-kcap-ok-")
    _create_first_pipe(ctx, Name=at_cap, SourceParameters=_batch(500), **wiring)
    kept = _settled(ctx, at_cap)
    assert kept["CurrentState"] == "STOPPED", f"the BatchSize 500 pipe settled in {kept['CurrentState']!r}"
    assert kept["SourceParameters"]["SqsQueueParameters"] == _batch(500)["SqsQueueParameters"], (
        f"the BatchSize 500 pipe reads back {kept['SourceParameters']!r}"
    )
    assert kept["Target"] == stream_arn, "the accepted pipe does not read back its Kinesis stream target"

    over_cap = ctx.unique_name("sim2real-kcap-no-")
    ctx.on_cleanup(lambda n=over_cap: _drop_pipe(ctx, n))
    got = _refusal(lambda: pipes.create_pipe(Name=over_cap, SourceParameters=_batch(501), **wiring))
    detail = "The configured batch size 501 is greater than the max supported batch size 500 for target kinesis."
    expected = json.dumps({"ValidationErrorFields": [{"Name": "BatchSize", "Message": detail}]}, separators=(",", ":"))
    assert got == ("ValidationException", expected), f"BatchSize 501 into a Kinesis target was answered {got!r}"
    gone = _refusal(lambda: pipes.describe_pipe(Name=over_cap))
    assert gone == ("NotFoundException", f"Pipe {over_cap} does not exist."), (
        f"the refused CreatePipe left something behind: DescribePipe answered {gone!r}"
    )
    after = pipes.describe_pipe(Name=at_cap)["SourceParameters"]["SqsQueueParameters"]
    assert after == _batch(500)["SqsQueueParameters"], f"the accepted pipe changed to {after!r}"


def _batch(size: int) -> dict:
    return {"SqsQueueParameters": {"BatchSize": size, "MaximumBatchingWindowInSeconds": _WINDOW_S}}


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_queue(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-kcap-src-")
    url = sqs.create_queue(QueueName=name, tags=dict(_OWNER))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r}, not the new queue's ARN"
    )
    return arn


def _own_stream(ctx) -> str:
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kcap-dst-")
    kinesis.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags=dict(_OWNER))
    ctx.on_cleanup(lambda: _drop_stream(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn), (
        f"DescribeStreamSummary returned StreamARN {arn!r}, not the new stream's ARN"
    )
    return arn


def _drop_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _pipe_role(ctx, queue_arn: str, target_statement: dict) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kcap-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _OWNER.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Role.Arn {arn!r}, not the new role's ARN"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        target_statement,
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="pipe-io", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe-io"), "NoSuchEntity"))
    return arn


def _create_first_pipe(ctx, **request) -> None:
    """CreatePipe for the accepted leg; a fresh role is retried a bounded number of times."""
    pipes = ctx.client("pipes")
    name = request["Name"]
    ctx.on_cleanup(lambda: _drop_pipe(ctx, name))
    pause = 2.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            return
        except ClientError as exc:
            # A just-created role is not yet assumable by the service (IAM propagation).
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _settled(ctx, name: str) -> dict:
    """DescribePipe once the pipe has left every in-progress state."""
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        desc = pipes.describe_pipe(Name=name)
        if not desc["CurrentState"].endswith("ING"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} at the deadline")
        time.sleep(2)


def _drop_pipe(ctx, name: str) -> None:
    """Delete the pipe once no transition is in flight, then wait until DescribePipe is NotFound."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + 150.0
    deleted = False
    while time.monotonic() < deadline:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not deleted and not state.endswith("ING"):
            try:
                pipes.delete_pipe(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NotFoundException", "ConflictException"):
                    raise
            else:
                deleted = True
        time.sleep(2)
    raise AssertionError(f"pipe {name} was still present 150 s into its teardown")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
