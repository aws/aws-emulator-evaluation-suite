"""durable-wait-cancel-checkpoint-records-wait-cancelled."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-wait-cancel-checkpoint-records-wait-cancelled"
GROUP = "state-machine"
SERVICES = ["lambda"]

# A handler that drives the checkpoint API itself: it starts a long wait, then cancels it.
_SOURCE = '''
import json
import os

import boto3

_lambda = boto3.client("lambda")


def lambda_handler(event, context):
    arn = event["DurableExecutionArn"]
    token = event["CheckpointToken"]
    order = None
    for op in event.get("InitialExecutionState", {}).get("Operations", []):
        if op.get("Type") == "EXECUTION":
            order = json.loads(op["ExecutionDetails"]["InputPayload"])["order"]
    token = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[{"Id": "hold", "Name": "hold", "Type": "WAIT", "Action": "START",
                  "WaitOptions": {"WaitSeconds": int(os.environ["HOLD_S"])}}],
    )["CheckpointToken"]
    after = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[{"Id": "hold", "Name": "hold", "Type": "WAIT", "Action": "CANCEL"}],
    )
    states = {op["Id"]: op.get("Status")
              for op in after.get("NewExecutionState", {}).get("Operations", [])}
    return {"Status": "SUCCEEDED",
            "Result": json.dumps({"order": order, "hold": states.get("hold")})}
'''

_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget_s(ctx, cap_s: float) -> float:
    return max(5.0, min(cap_s, _time_left(ctx) - 60.0))


def _poll(ctx, read, done, cap_s: float, what: str):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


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
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only to checkpoint this function and write its logs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dcancel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": log_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _make_function(ctx, fn_name: str, role_arn: str) -> None:
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": buf.getvalue()},
                Timeout=60, Environment={"Variables": {"HOLD_S": "600"}}, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Message"] != _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _status(lam, arn: str) -> str:
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NOT_VISIBLE_YET"
        raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CANCEL checkpoint on a started wait ends that wait as WaitCancelled in history, the
    checkpoint response reports it CANCELLED, and the execution succeeds without it completing.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CheckpointDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-dcancel-")
    role_arn = _make_role(ctx, fn_name)
    _make_function(ctx, fn_name, role_arn)

    order = ctx.unique_name("ord-")
    resp = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("cancel-"),
        Payload=json.dumps({"order": order}).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]

    final = _poll(ctx, lambda: _status(lam, arn),
                  lambda s: s in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"), 180,
                  "the execution reaching a terminal status")
    detail = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert final == "SUCCEEDED", f"execution ended {final!r}: {detail.get('Error')!r}"
    result = json.loads(detail["Result"])
    assert result == {"order": order, "hold": "CANCELLED"}, (
        f"the handler saw {result!r}; expected its order back and the wait reported CANCELLED"
    )

    events = _history(lam, arn)
    kinds = [(e["EventType"], e.get("Id")) for e in events]
    hold = [e for e in events if e.get("Id") == "hold"]
    assert [e["EventType"] for e in hold] == ["WaitStarted", "WaitCancelled"], (
        f"the wait's own events were {[e['EventType'] for e in hold]!r}; history {kinds!r}"
    )
    assert hold[0]["WaitStartedDetails"]["Duration"] == 600, (
        f"WaitStarted recorded {hold[0]['WaitStartedDetails']!r}, expected a 600 second wait"
    )
    done = [e for e in events if e["EventType"] == "ExecutionSucceeded"]
    assert len(done) == 1 and json.loads(done[0]["ExecutionSucceededDetails"]["Result"]["Payload"]) == result, (
        f"expected one ExecutionSucceeded carrying {result!r}; history {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
