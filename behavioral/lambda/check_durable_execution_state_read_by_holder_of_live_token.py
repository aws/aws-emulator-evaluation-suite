"""durable-execution-state-read-by-holder-of-live-token."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-state-read-by-holder-of-live-token"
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
    name = ctx.unique_name("sim2real-dstate-role-")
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller holding a running invocation's checkpoint token reads the execution state:
    one EXECUTION operation, STARTED, carrying the exact input the execution was started with;
    once a step is checkpointed, MaxItems=1 pages the two operations through NextMarker.
    """
    lam, sqs, iam, logs = ctx.client("lambda"), ctx.client("sqs"), ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-dstate-")
    outbox, outbox_arn = _queue(ctx, sqs, "sim2real-dstate-out-")
    inbox, inbox_arn = _queue(ctx, sqs, "sim2real-dstate-in-")
    role_arn = _role(ctx, iam, outbox_arn, inbox_arn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _function(ctx, lam, fn, role_arn, outbox, inbox)

    execution = ctx.unique_name("ledger-")
    order = {"order": execution, "lines": [{"sku": "A-17", "qty": 3}]}
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps(order).encode(), DurableExecutionName=execution)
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
    token = handed["token"]
    assert _TOKEN.fullmatch(token), f"the invocation's checkpoint token is not base64-shaped ({len(token)} chars)"

    state = lam.get_durable_execution_state(DurableExecutionArn=arn, CheckpointToken=token)
    ops = state["Operations"]
    assert "NextMarker" not in state, f"a one-operation state answered a NextMarker: {sorted(state)!r}"
    assert [o["Type"] for o in ops] == ["EXECUTION"], f"state operations: {[o.get('Type') for o in ops]!r}"
    root = ops[0]
    assert root["Status"] == "STARTED", f"the EXECUTION operation is {root.get('Status')!r}, not STARTED"
    assert json.loads(root["ExecutionDetails"]["InputPayload"]) == order, (
        f"the EXECUTION operation's input differs from the invoke payload: {root.get('ExecutionDetails')!r}")
    assert "StartTimestamp" in root and "EndTimestamp" not in root, (
        f"a running EXECUTION operation should carry a start time and no end time: {sorted(root)!r}")

    # With a second operation recorded, a one-item page leaves the other behind its NextMarker.
    marked = lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token, ClientToken=str(uuid.uuid4()),
        Updates=[{"Id": "tally-1", "Type": "STEP", "Action": "START", "Name": "tally"}])
    token = marked["CheckpointToken"]
    assert _TOKEN.fullmatch(token), f"the checkpoint answered no base64 token ({len(token)} chars)"
    whole = lam.get_durable_execution_state(DurableExecutionArn=arn, CheckpointToken=token)
    every = sorted(o["Id"] for o in whole["Operations"])
    assert every == sorted([root["Id"], "tally-1"]), f"unpaged state lists {len(every)} operations"
    first = lam.get_durable_execution_state(DurableExecutionArn=arn, CheckpointToken=token, MaxItems=1)
    assert len(first["Operations"]) == 1, f"MaxItems=1 answered {len(first['Operations'])} operations"
    assert first.get("NextMarker"), f"a first page of one of two operations has no NextMarker: {sorted(first)!r}"
    rest = lam.get_durable_execution_state(DurableExecutionArn=arn, CheckpointToken=token, MaxItems=1,
                                           Marker=first["NextMarker"])
    assert len(rest["Operations"]) == 1, f"the page after the marker has {len(rest['Operations'])} operations"
    paged = sorted(o["Id"] for o in first["Operations"] + rest["Operations"])
    assert paged == every, "the two one-item pages do not together list each operation once"

    reply = json.dumps({"order": execution, "accepted": True})
    sqs.send_message(QueueUrl=inbox, MessageBody=reply)
    final = _final(ctx, lam, arn)
    assert final["Status"] == "SUCCEEDED", f"execution ended {final['Status']!r}, not SUCCEEDED"
    described = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert json.loads(described["InputPayload"]) == order, "GetDurableExecution input differs from the state read"
    assert json.loads(described["Result"]) == json.loads(reply), (
        f"the execution result is not the answer the handler returned: {described.get('Result')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
