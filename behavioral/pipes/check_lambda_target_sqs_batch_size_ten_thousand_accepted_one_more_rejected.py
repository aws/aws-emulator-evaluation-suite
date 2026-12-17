"""lambda-target-sqs-batch-size-ten-thousand-accepted-one-more-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-sqs-batch-size-ten-thousand-accepted-one-more-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_TAG = "sim2real"
_HANDLER = "def handler(event, context):\n    return {'count': len(event)}\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _swallow_missing(undo, *codes: str):
    """A teardown that ignores only the resource's own not-found codes and raises on the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _role(ctx, iam, prefix: str, principal: str, policy: dict | None) -> str:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": _TAG, "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_swallow_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _pipe_gone(pipes, name: str, budget_s: float = 240.0) -> None:
    """DeletePipe, then poll DescribePipe until NotFound so the role outlives the pipe."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still present {budget_s:.0f}s after DeletePipe")
        time.sleep(2)


def _settled(pipes, name: str, budget_s: float) -> dict:
    """DescribePipe polled until the pipe leaves its CREATING state."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] != "CREATING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still CREATING after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Lambda target sets no batch cap of its own, so an SQS-source BatchSize of 10000, the
    source maximum, is accepted and read back; 10001 on the same wiring is refused, no pipe left.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    pipes = ctx.client("pipes")

    queue = ctx.unique_name("sim2real-pipes-lbs-src-")
    url = sqs.create_queue(QueueName=queue, tags={_TAG: queue})["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda: sqs.delete_queue(QueueUrl=url),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    fn_role = _role(ctx, iam, "sim2real-pipes-lbs-fnrole-", "lambda.amazonaws.com", None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn = ctx.unique_name("sim2real-pipes-lbs-fn-")
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=fn_role, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Tags={_TAG: fn},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A fresh execution role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_swallow_missing(lambda: lam.delete_function(FunctionName=fn),
                                    "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipe_role = _role(ctx, iam, "sim2real-pipes-lbs-pipe-", "pipes.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        ],
    })
    # fixed-wait: IAM exposes no condition for a new role becoming assumable by the service,
    # and a pipe whose role is not yet usable fails after it is accepted.
    time.sleep(10)

    def request(name: str, batch: int) -> dict:
        return dict(
            Name=name, RoleArn=pipe_role, Source=queue_arn, Target=fn_arn, DesiredState="STOPPED",
            SourceParameters={"SqsQueueParameters": {
                "BatchSize": batch, "MaximumBatchingWindowInSeconds": 1}},
            Tags={_TAG: name},
        )

    at_limit = ctx.unique_name("sim2real-pipes-lbs-ok-")
    ctx.on_cleanup(lambda: _pipe_gone(pipes, at_limit))
    pipes.create_pipe(**request(at_limit, 10000))
    left = ctx.time_left()
    desc = _settled(pipes, at_limit, 180.0 if left is None else max(30.0, min(180.0, left - 90)))
    assert desc["CurrentState"] == "STOPPED", (
        f"the BatchSize 10000 pipe settled {desc['CurrentState']!r}: {desc.get('StateReason')!r}"
    )
    got = desc["SourceParameters"]["SqsQueueParameters"]
    assert got == {"BatchSize": 10000, "MaximumBatchingWindowInSeconds": 1}, (
        f"accepted pipe read back SqsQueueParameters {got!r}"
    )
    assert desc["Target"] == fn_arn, f"accepted pipe targets {desc['Target']!r}"

    over = ctx.unique_name("sim2real-pipes-lbs-over-")
    ctx.on_cleanup(lambda: _pipe_gone(pipes, over))
    code, message = _refusal(lambda: pipes.create_pipe(**request(over, 10001)))
    assert (code, message) == (
        "ValidationException",
        "[numeric instance is greater than the required maximum (maximum: 10000, found: 10001)]",
    ), (
        f"BatchSize 10001 gave {(code, message)!r}"
    )
    code, message = _refusal(lambda: pipes.describe_pipe(Name=over))
    assert (code, message) == ("NotFoundException", f"Pipe {over} does not exist."), (
        f"after the refusal DescribePipe gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
