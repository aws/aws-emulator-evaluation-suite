"""update-event-invoke-config-on-failure-queue-receives-the-failed-event."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-invoke-config-on-failure-queue-receives-the-failed-event"
GROUP = "async-destinations"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_HANDLER = """
def handler(event, context):
    if event.get("fail"):
        raise RuntimeError("refusing " + event["marker"])
    return {"handled": event.get("marker")}
"""


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


def _execution_role(ctx, iam, queue_arn: str) -> str:
    """A role Lambda assumes that writes logs and may send only to the check's own queue."""
    name = ctx.unique_name("sim2real-onfail-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY),
                             "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-to-failure-queue",
                        PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-to-failure-queue"),
        "NoSuchEntity"))
    return arn


def _create_function(lam, fn: str, role_arn: str) -> str:
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip("app.py", _HANDLER)}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            # A new execution role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, fn: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=fn).get("State")
        if state == "Active":
            return
        if state == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function did not become Active; State={state!r}")
        time.sleep(2)


def _first_record(sqs, url: str, budget_s: float) -> dict:
    """The first message body on ``url``, parsed; raises if none arrives within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                   WaitTimeSeconds=10).get("Messages", [])
        if msgs:
            return json.loads(msgs[0]["Body"])
    raise AssertionError(f"no record reached the on-failure queue within {budget_s:.0f}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An SQS queue set as OnFailure by UpdateFunctionEventInvokeConfig receives Lambda's record of
    an asynchronous event the function failed, while the update keeps the earlier retry setting.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    queue = ctx.unique_name("sim2real-onfail-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_arn = _execution_role(ctx, iam, queue_arn)
    fn = ctx.unique_name("sim2real-onfail-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)

    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=0)
    lam.update_function_event_invoke_config(
        FunctionName=fn, DestinationConfig={"OnFailure": {"Destination": queue_arn}}
    )
    stored = lam.get_function_event_invoke_config(FunctionName=fn)
    assert stored["DestinationConfig"]["OnFailure"].get("Destination") == queue_arn, (
        f"GetFunctionEventInvokeConfig shows OnFailure {stored['DestinationConfig']!r}, "
        f"expected the queue set by the update"
    )
    assert stored.get("MaximumRetryAttempts") == 0, (
        f"the update dropped the earlier MaximumRetryAttempts=0: {stored.get('MaximumRetryAttempts')!r}"
    )

    marker = str(uuid.uuid4())
    event = {"fail": True, "marker": marker}
    status = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=json.dumps(event).encode())["StatusCode"]
    assert status == 202, f"an Event invoke answered {status!r}, expected 202"

    record = _first_record(sqs, url, budget_s=min(240.0, (ctx.time_left() or 300.0) - 60.0))
    request = record.get("requestContext", {})
    assert record.get("requestPayload") == event, (
        f"the record's requestPayload is {record.get('requestPayload')!r}, expected {event!r}"
    )
    assert request.get("condition") == "RetriesExhausted", (
        f"the record's condition is {request.get('condition')!r}, expected 'RetriesExhausted'"
    )
    count = request.get("approximateInvokeCount")
    assert isinstance(count, int) and not isinstance(count, bool) and count >= 1, (
        f"the record's approximateInvokeCount is {count!r}, expected a positive integer"
    )
    assert request.get("functionArn") == f"{fn_arn}:$LATEST", (
        f"the record names function {request.get('functionArn')!r}, expected the unqualified "
        f"function's $LATEST"
    )
    response = record.get("responseContext", {})
    assert response.get("functionError") == "Unhandled", (
        f"the record's functionError is {response.get('functionError')!r}, expected 'Unhandled'"
    )
    payload = record.get("responsePayload", {})
    assert payload.get("errorType") == "RuntimeError" and payload.get(
        "errorMessage") == f"refusing {marker}", (
        f"the record's responsePayload is {payload!r}, expected the handler's RuntimeError"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
