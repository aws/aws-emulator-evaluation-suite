"""lambda-target-fire-and-forget-invokes-asynchronously."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-fire-and-forget-invokes-asynchronously"
GROUP = "lambda-invocation-type"
SERVICES = ["pipes"]

_TAG = {"sim2real": "pipes-invocation-type"}
_HANDLER = """
import os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    for record in event:
        _sqs.send_message(QueueUrl=os.environ["SEEN_URL"], MessageBody=record["body"])
    return {"handled": len(event)}
"""


def _guard(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _queue(ctx, prefix: str) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(
        _guard(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), f"CreateQueue QueueUrl {url!r}"
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes QueueArn {arn!r}"
    )
    return url, arn


def _role(ctx, principal: str, statements: list[dict]) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pipes-invt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), f"CreateRole Arn {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_guard(lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"), "NoSuchEntity"))
    return arn


def _retry_propagation(fn, codes: tuple[str, ...]):
    """Call ``fn``, retrying with backoff while a new role is still propagating."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _function(ctx, role_arn: str, seen_url: str, dest_arn: str) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-pipes-invt-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=name,
            Runtime="python3.13",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": buf.getvalue()},
            Timeout=30,
            Environment={"Variables": {"SEEN_URL": seen_url}},
            Tags=_TAG,
        )["FunctionArn"],
        ("InvalidParameterValueException",),
    )
    ctx.on_cleanup(_guard(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}", arn
    ), f"CreateFunction FunctionArn {arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    _retry_propagation(
        lambda: lam.put_function_event_invoke_config(
            FunctionName=name,
            MaximumRetryAttempts=0,
            DestinationConfig={"OnSuccess": {"Destination": dest_arn}},
        ),
        ("InvalidParameterValueException",),
    )
    return arn


def _delete_pipe(pipes, name: str, wait_s: float = 25.0) -> None:
    """DeletePipe, waiting out an in-flight transition, then poll until it is gone."""
    deadline = time.monotonic() + wait_s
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
            time.sleep(2)
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe still present {wait_s:.0f}s after DeletePipe")


def _running(ctx, name: str) -> dict:
    """Poll DescribePipe until the pipe is RUNNING; any other settled state fails."""
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    budget = 300.0 if left is None else max(10.0, min(300.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == "RUNNING":
            return desc
        if state.endswith("FAILED") or state == "STOPPED":
            raise AssertionError(f"pipe settled in {state!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {state!r} after {budget:.0f}s")
        time.sleep(2)


def _drain(sqs, url: str) -> list[str]:
    out = []
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for m in resp.get("Messages", []):
        out.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _payload_bodies(record_text: str) -> set[str]:
    """Bodies of the pipe batch carried in an asynchronous invocation record's requestPayload."""
    record = json.loads(record_text)
    assert record["requestContext"]["condition"] == "Success", f"destination record {record!r}"
    return {item["body"] for item in record["requestPayload"]}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was expected to be refused but returned {out!r}")


def _teardown_wait(ctx) -> float:
    """How long an in-body pipe deletion may wait, inside the check's remaining budget."""
    left = ctx.time_left()
    return 180.0 if left is None else max(10.0, min(180.0, left - 60.0))


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A Lambda target with InvocationType FIRE_AND_FORGET is invoked asynchronously, so its
    on-success destination records the batch; a twin pipe left at the REQUEST_RESPONSE default
    invokes the same function synchronously and produces no destination record.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    sqs = ctx.client("sqs")
    pipes = ctx.client("pipes")

    async_url, async_arn = _queue(ctx, "sim2real-pipes-invt-async-")
    sync_url, sync_arn = _queue(ctx, "sim2real-pipes-invt-sync-")
    seen_url, seen_arn = _queue(ctx, "sim2real-pipes-invt-seen-")
    dest_url, dest_arn = _queue(ctx, "sim2real-pipes-invt-dest-")

    fn_role = _role(
        ctx,
        "lambda.amazonaws.com",
        [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [seen_arn, dest_arn]}],
    )
    fn_arn = _function(ctx, fn_role, seen_url, dest_arn)

    pipe_role = _role(
        ctx,
        "pipes.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": [async_arn, sync_arn],
            },
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        ],
    )

    batch_of_one = {"SqsQueueParameters": {"BatchSize": 1}}
    async_pipe = ctx.unique_name("sim2real-pipes-invt-async-")
    _retry_propagation(
        lambda: pipes.create_pipe(
            Name=async_pipe,
            RoleArn=pipe_role,
            Source=async_arn,
            SourceParameters=batch_of_one,
            Target=fn_arn,
            TargetParameters={"LambdaFunctionParameters": {"InvocationType": "FIRE_AND_FORGET"}},
            Tags=_TAG,
        ),
        ("ValidationException",),
    )
    ctx.on_cleanup(lambda: _delete_pipe(pipes, async_pipe))
    sync_pipe = ctx.unique_name("sim2real-pipes-invt-sync-")
    pipes.create_pipe(
        Name=sync_pipe,
        RoleArn=pipe_role,
        Source=sync_arn,
        SourceParameters=batch_of_one,
        Target=fn_arn,
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _delete_pipe(pipes, sync_pipe))

    async_desc = _running(ctx, async_pipe)
    _running(ctx, sync_pipe)
    invocation = async_desc["TargetParameters"]["LambdaFunctionParameters"]["InvocationType"]
    assert invocation == "FIRE_AND_FORGET", f"DescribePipe InvocationType {invocation!r}"

    token = uuid.uuid4().hex
    async_body, sync_body = f"async-{token}", f"sync-{token}"
    sent_at = time.monotonic()
    sqs.send_message(QueueUrl=async_url, MessageBody=async_body)
    sqs.send_message(QueueUrl=sync_url, MessageBody=sync_body)

    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 150.0))
    deadline = time.monotonic() + budget
    seen: set[str] = set()
    recorded: set[str] = set()
    latency = None
    while not ({async_body, sync_body} <= seen and latency is not None):
        seen.update(_drain(sqs, seen_url))
        for text in _drain(sqs, dest_url):
            recorded |= _payload_bodies(text)
        if latency is None and async_body in recorded:
            latency = time.monotonic() - sent_at
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the function saw {sorted(seen)!r} and the destination "
                f"recorded {sorted(recorded)!r}; expected both bodies seen and the async one recorded"
            )
        time.sleep(1)

    # The synchronous twin's message would have reached the destination by now if it were async;
    # hold its absence over three times the measured asynchronous latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        for text in _drain(sqs, dest_url):
            recorded |= _payload_bodies(text)
        time.sleep(1)
    assert recorded == {async_body}, (
        f"destination recorded {sorted(recorded)!r}; expected only the FIRE_AND_FORGET body"
    )
    # Delete before the role and function the pipe uses are torn down, and prove it gone.
    _delete_pipe(pipes, async_pipe, wait_s=_teardown_wait(ctx))
    gone = _refusal(lambda: pipes.describe_pipe(Name=async_pipe))
    assert gone == ("NotFoundException", f"Pipe {async_pipe} does not exist."), f"DescribePipe after DeletePipe returned {gone!r}"
    _delete_pipe(pipes, sync_pipe, wait_s=_teardown_wait(ctx))
    gone = _refusal(lambda: pipes.describe_pipe(Name=sync_pipe))
    assert gone == ("NotFoundException", f"Pipe {sync_pipe} does not exist."), f"DescribePipe after DeletePipe returned {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
