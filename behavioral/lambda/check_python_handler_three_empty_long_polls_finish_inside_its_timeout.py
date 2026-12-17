"""python-handler-three-empty-long-polls-finish-inside-its-timeout."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-handler-three-empty-long-polls-finish-inside-its-timeout"
GROUP = "runtime"
SERVICES = ["lambda"]

_POLLS = 3
_WAIT_S = 20
_FUNCTION_TIMEOUT_S = 120
_ASSUME_REFUSED = "The role defined for the function cannot be assumed by Lambda."

_HANDLER = f"""
import time
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    polls = []
    began = time.monotonic()
    for _ in range({_POLLS}):
        start = time.monotonic()
        answer = _sqs.receive_message(
            QueueUrl=event["queue_url"], WaitTimeSeconds={_WAIT_S}, MaxNumberOfMessages=1
        )
        polls.append({{
            "seconds": time.monotonic() - start,
            "message_count": len(answer.get("Messages", [])),
        }})
    return {{"polls": polls, "handler_seconds": time.monotonic() - began}}
"""


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner leaves this check, never below 10 s."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(10.0, min(want, left - 30.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete log group ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _delete_function(lam, name: str, budget_s: float) -> None:
    """Delete the function and read until it is gone, so its role outlives it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _execution_role(ctx, queue_arn: str) -> str:
    """A role Lambda may assume whose only grant is ReceiveMessage on the check's queue."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lpoll-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert role["Arn"].endswith(f":role/{name}"), f"role ARN has shape {role['Arn']!r}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:ReceiveMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="receive", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="receive"), "NoSuchEntity"
    ))
    return role["Arn"]


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried a bounded number of times while the new role propagates."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Handler="app.handler",
                Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)},
                Timeout=_FUNCTION_TIMEOUT_S,
                MemorySize=256,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_REFUSED:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(lam, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return conf
        assert conf["State"] == "Pending", (
            f"function left Pending for {conf['State']!r}: {conf.get('StateReasonCode')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"function still Pending after {budget_s:.0f}s")
        time.sleep(2)


def _invoke(lam, name: str, queue_url: str) -> tuple[dict, dict]:
    """Invoke synchronously; a first call refused for a still-propagating grant is retried."""
    attempt = 0
    while True:
        resp = lam.invoke(
            FunctionName=name, Payload=json.dumps({"queue_url": queue_url}).encode()
        )
        body = json.loads(resp["Payload"].read())
        denied = "FunctionError" in resp and "AccessDenied" in str(body.get("errorMessage"))
        if not denied or attempt == 4:
            return resp, body
        time.sleep(2 ** attempt)
        attempt += 1


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/best-practices-setting-up-long-polling.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A function with a 120 s timeout that long-polls its empty queue three times for 20 s each
    runs all three polls to an empty answer and returns normally, without being cut off.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-timeout.html
    """
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    # The synchronous call lasts about a minute: the client must wait past it and never resend.
    lam = ctx.client("lambda", config=Config(
        read_timeout=_FUNCTION_TIMEOUT_S + 30, retries={"total_max_attempts": 1}
    ))

    queue_name = ctx.unique_name("sim2real-lpoll-q-")
    queue_url = sqs.create_queue(
        QueueName=queue_name, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    assert queue_url.endswith(f"/{queue_name}"), f"queue URL has shape {queue_url!r}"
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    assert queue_arn.endswith(f":{queue_name}"), f"queue ARN has shape {queue_arn!r}"

    role_arn = _execution_role(ctx, queue_arn)
    fn = ctx.unique_name("sim2real-lpoll-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}", _budget_s(ctx, 60)))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(lambda: _delete_function(lam, fn, _budget_s(ctx, 60)))
    conf = _wait_active(lam, fn, _budget_s(ctx, 120))
    assert conf["Timeout"] == _FUNCTION_TIMEOUT_S, f"function Timeout reads {conf['Timeout']!r}"

    started = time.monotonic()
    resp, body = _invoke(lam, fn, queue_url)
    waited = time.monotonic() - started

    assert resp["StatusCode"] == 200, f"Invoke StatusCode was {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"the invocation failed with {resp.get('FunctionError')!r}: {body!r}"
    )
    polls = body["polls"]
    assert len(polls) == _POLLS, f"handler reported {len(polls)} polls, expected {_POLLS}: {body!r}"
    counts = [p["message_count"] for p in polls]
    assert counts == [0] * _POLLS, f"the empty queue answered with message counts {counts!r}"
    # elapsed-bound: an empty long poll is held for its WaitTimeSeconds; 5 s of slack below it.
    short = [round(p["seconds"], 2) for p in polls if p["seconds"] < _WAIT_S - 5]
    assert short == [], f"long polls on the empty queue returned early, after {short!r} s"
    # elapsed-bound: the caller itself waited out three held polls, measured outside the function.
    assert waited >= _POLLS * (_WAIT_S - 5), (
        f"Invoke returned after {waited:.1f}s, before three {_WAIT_S}s polls could have finished"
    )

    visible = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert visible == "0", f"the queue the function polled now reports {visible!r} messages"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
