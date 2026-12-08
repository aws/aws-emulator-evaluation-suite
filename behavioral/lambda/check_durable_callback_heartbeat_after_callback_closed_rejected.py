"""durable-callback-heartbeat-after-callback-closed-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-heartbeat-after-callback-closed-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

# The handler hands its invocation's ARN and checkpoint token to the caller, then holds the
# invocation open until the caller answers on a second queue with the result to return.
_HANDLER = '''
import json
import os

import boto3

_queues = boto3.client("sqs")


def handler(event, context):
    _queues.send_message(QueueUrl=os.environ["OUTBOX"], MessageBody=json.dumps(
        {"arn": event["DurableExecutionArn"], "token": event["CheckpointToken"]}))
    while context.get_remaining_time_in_millis() > 25000:
        got = _queues.receive_message(QueueUrl=os.environ["INBOX"], WaitTimeSeconds=20,
                                      MaxNumberOfMessages=1).get("Messages", [])
        if got:
            _queues.delete_message(QueueUrl=os.environ["INBOX"], ReceiptHandle=got[0]["ReceiptHandle"])
            return {"Status": "SUCCEEDED", "Result": got[0]["Body"]}
    return {"Status": "FAILED", "Error": {"ErrorType": "NoAnswer", "ErrorMessage": "no answer arrived"}}
'''

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_TOKEN = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _left(ctx) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else left


def _wait_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the run still has, never below a floor."""
    return max(5.0, min(want, _left(ctx) - 40.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 45.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _role(ctx, iam, outbox_arn: str, inbox_arn: str) -> str:
    """An execution role that may use only the two queues; with no logs grant no log group appears."""
    name = ctx.unique_name("sim2real-dlate-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": outbox_arn},
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"], "Resource": inbox_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="queues-only", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queues-only"),
                             "NoSuchEntity"))
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("holder.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, fn: str, role_arn: str, outbox: str, inbox: str) -> None:
    attempt = 0
    while True:
        attempt += 1
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="holder.handler",
                Code={"ZipFile": _zip()}, Timeout=120, MemorySize=128,
                Environment={"Variables": {"OUTBOX": outbox, "INBOX": inbox}},
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda; that is the only retry.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"function went Failed: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} at its deadline"
        time.sleep(2)


def _settle(lam, arn: str) -> None:
    """Stop the execution if it still runs, and wait until it is in a terminal state."""
    deadline = time.monotonic() + 40.0
    while True:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status in _DONE:
            return
        if status == "RUNNING":
            try:
                lam.stop_durable_execution(DurableExecutionArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} after 40s of cleanup")
        time.sleep(2)


def _handoff(ctx, sqs, outbox: str) -> dict:
    """The ARN and checkpoint token the running invocation sent."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while time.monotonic() < deadline:
        wait = int(max(1, min(20, deadline - time.monotonic())))
        got = sqs.receive_message(QueueUrl=outbox, WaitTimeSeconds=wait, MaxNumberOfMessages=1).get("Messages", [])
        if got:
            sqs.delete_message(QueueUrl=outbox, ReceiptHandle=got[0]["ReceiptHandle"])
            return json.loads(got[0]["Body"])
    raise AssertionError("the durable invocation never handed over its execution ARN and checkpoint token")


def _final(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        got = lam.get_durable_execution(DurableExecutionArn=arn)
        if got["Status"] in _DONE:
            return got
        assert time.monotonic() < deadline, f"execution still {got['Status']!r} at its deadline"
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _callback_events(lam, arn: str) -> list:
    events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
    return [e["EventType"] for e in events if e.get("Id") == "review-1"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once a callback has succeeded, a heartbeat for it is refused with CallbackTimeoutException,
    while the same heartbeat succeeded while the callback was open; the result stays as sent.
    """
    lam, sqs, iam, logs = ctx.client("lambda"), ctx.client("sqs"), ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-dlate-")
    outbox, outbox_arn = _queue(ctx, sqs, "sim2real-dlate-out-")
    inbox, inbox_arn = _queue(ctx, sqs, "sim2real-dlate-in-")
    role_arn = _role(ctx, iam, outbox_arn, inbox_arn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _function(ctx, lam, fn, role_arn, outbox, inbox)

    execution = ctx.unique_name("refund-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps({"refund": execution}).encode(), DurableExecutionName=execution)
    assert started["StatusCode"] == 202, f"an Event invoke answered {started['StatusCode']!r}, not 202"
    arn = started.get("DurableExecutionArn")
    shape = re.compile(rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
                       rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution)}/[A-Za-z0-9_-]+")
    assert isinstance(arn, str) and shape.fullmatch(arn), (
        f"DurableExecutionArn does not name this function and execution: "
        f"{'absent' if arn is None else f'{len(arn)} chars'}")
    ctx.on_cleanup(lambda: _settle(lam, arn))

    handed = _handoff(ctx, sqs, outbox)
    assert handed["arn"] == arn, "the invocation ran under a different execution ARN than Invoke returned"
    opened = lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=handed["token"], ClientToken=str(uuid.uuid4()),
        Updates=[{"Id": "review-1", "Type": "CALLBACK", "Action": "START", "Name": "review",
                  "CallbackOptions": {"TimeoutSeconds": 240, "HeartbeatTimeoutSeconds": 120}}])
    token = opened["CheckpointToken"]
    ops = {o["Id"]: o for o in lam.get_durable_execution_state(
        DurableExecutionArn=arn, CheckpointToken=token)["Operations"]}
    assert "review-1" in ops, f"the started callback is missing from the state: {sorted(ops)!r}"
    callback_id = ops["review-1"]["CallbackDetails"]["CallbackId"]
    assert _TOKEN.fullmatch(callback_id), f"CallbackId is not base64-shaped ({len(callback_id)} chars)"

    # The legal neighbour: the same heartbeat while the callback is open.
    beat = lam.send_durable_execution_callback_heartbeat(CallbackId=callback_id)
    assert beat["ResponseMetadata"]["HTTPStatusCode"] == 200, f"open heartbeat answered {beat['ResponseMetadata']!r}"

    decision = json.dumps({"refund": execution, "granted": False})
    lam.send_durable_execution_callback_success(CallbackId=callback_id, Result=decision.encode())
    # Completion reaches the execution's history asynchronously; wait until it is recorded.
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while _callback_events(lam, arn) != ["CallbackStarted", "CallbackSucceeded"]:
        assert time.monotonic() < deadline, f"callback history is {_callback_events(lam, arn)!r} at its deadline"
        time.sleep(2)

    got = _refusal(lambda: lam.send_durable_execution_callback_heartbeat(CallbackId=callback_id))
    assert got == ("CallbackTimeoutException", "The callback is either timed out or already completed"), (
        f"late heartbeat refused with {got!r}")

    events = lam.get_durable_execution_history(DurableExecutionArn=arn, IncludeExecutionData=True)["Events"]
    mine = [e for e in events if e.get("Id") == "review-1"]
    assert [e["EventType"] for e in mine] == ["CallbackStarted", "CallbackSucceeded"], (
        f"the refused heartbeat changed the callback history: {[e.get('EventType') for e in mine]!r}")
    assert mine[1]["CallbackSucceededDetails"]["Result"]["Payload"] == decision, (
        f"the callback result is no longer the one sent: {mine[1].get('CallbackSucceededDetails')!r}")

    sqs.send_message(QueueUrl=inbox, MessageBody=json.dumps({"refund": execution, "closed": True}))
    final = _final(ctx, lam, arn)
    assert final["Status"] == "SUCCEEDED", f"execution ended {final['Status']!r}, not SUCCEEDED"
    assert _callback_events(lam, arn) == ["CallbackStarted", "CallbackSucceeded"], (
        f"history for the callback after completion: {_callback_events(lam, arn)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
