"""on-failure-queue-the-execution-role-cannot-send-to-is-rejected-until-granted."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-failure-queue-the-execution-role-cannot-send-to-is-rejected-until-granted"
GROUP = "error-propagation"
SERVICES = ["lambda", "sqs"]

_HANDLER = """
def handler(event, context):
    raise ValueError("async event refused: " + event["tag"])
"""

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
    """Delete ``name`` until it reads absent ``reads`` times running; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call raises naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _budget(ctx, want_s: float) -> float:
    """``want_s`` cut to the runner's remaining time, less a margin."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An asynchronous OnFailure queue the execution role may not send to is refused and nothing is
    stored; once the role is granted sqs:SendMessage the identical call is accepted, and a failing
    event then reaches that queue as its invocation record.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-ofq-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ofq-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    refusal = "does not have permissions to call SendMessage"

    role = ctx.unique_name("sim2real-xsvc-ofq-r-")
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def put_config():
        return lam.put_function_event_invoke_config(
            FunctionName=fn, MaximumRetryAttempts=0,
            DestinationConfig={"OnFailure": {"Destination": queue_arn}})

    # Registered before the refused call, so a target that accepts it leaves nothing behind.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    code, message = _refusal(put_config)
    assert code == "InvalidParameterValueException" \
        and message.startswith(f"The function execution role {refusal} on ") \
        and message.endswith(queue_arn), (
            f"an OnFailure queue the role cannot send to answered {code!r}: {message!r}")

    code, message = _refusal(lambda: lam.get_function_event_invoke_config(FunctionName=fn))
    assert code == "ResourceNotFoundException" and message.startswith("The function ") \
        and message.endswith(":$LATEST doesn't have an EventInvokeConfig"), (
            f"after the refusal the configuration reads back as {code!r}: {message!r}")

    iam.put_role_policy(RoleName=role, PolicyName="send-failures", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-failures"),
        "NoSuchEntity"))

    # The grant just written propagates; the same refusal is retried a bounded number of times.
    for attempt in range(10):
        try:
            stored = put_config()
            break
        except ClientError as exc:
            if refusal not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    assert stored["DestinationConfig"]["OnFailure"]["Destination"] == queue_arn, (
        f"the accepted call stored {stored.get('DestinationConfig')!r}")
    read = lam.get_function_event_invoke_config(FunctionName=fn)
    assert read["DestinationConfig"]["OnFailure"]["Destination"] == queue_arn, (
        f"the configuration reads back {read.get('DestinationConfig')!r}")

    tag = ctx.unique_name("evt-")
    resp = lam.invoke(FunctionName=fn, InvocationType="Event",
                      Payload=json.dumps({"tag": tag}).encode())
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}"

    deadline = time.monotonic() + _budget(ctx, 240.0)
    records: list = []
    while not records:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=10).get("Messages", [])
        for m in got:
            records.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        assert records or time.monotonic() < deadline, "no invocation record reached the queue"
    assert len(records) == 1, f"one failed event produced {len(records)} records"
    rec = records[0]
    assert rec.get("requestPayload") == {"tag": tag}, (
        f"the record's requestPayload is {rec.get('requestPayload')!r}")
    ctx_part = rec.get("requestContext", {})
    assert ctx_part.get("condition") == "RetriesExhausted", (
        f"requestContext.condition is {ctx_part.get('condition')!r}")
    assert rec.get("responsePayload", {}).get("errorMessage") == f"async event refused: {tag}", (
        f"the record's responsePayload is {rec.get('responsePayload')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
