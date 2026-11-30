"""durable-chained-invoke-error-recorded-in-history."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-chained-invoke-error-recorded-in-history"
GROUP = "chained-invoke"
SERVICES = ["lambda"]

_REFUSAL = "quantity must be positive"

_CALLEE = '''
def lambda_handler(event, context):
    if event["quantity"] <= 0:
        raise ValueError("quantity must be positive")
    return {"reserved": event["quantity"] * 2}
'''

_CALLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    good = context.invoke(event["target"], {"quantity": 3}, name="reserve-three")
    try:
        context.invoke(event["target"], {"quantity": -1}, name="reserve-negative")
    except Exception as exc:
        return {"good": good, "caught": type(exc).__name__}
    return {"good": good, "caught": None}
'''


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean gone."""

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


def _poll(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, prefix: str) -> str:
    name = ctx.unique_name("sim2real-durchain-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{prefix}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{prefix}*"},
            {"Effect": "Allow",
             "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState",
                        "lambda:InvokeFunction"],
             "Resource": [f"{fn_arn}*", f"{fn_arn}*:*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="chain", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="chain"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, name: str, role_arn: str, source: str, **extra) -> None:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": _zip(source)},
                Timeout=30, MemorySize=128, Tags={"sim2real": CHECK}, **extra,
            )
            break
        except ClientError as exc:
            # A new role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events += page["Events"]
        marker = page.get("NextMarker")
        if not marker:
            return events


def _named(events: list, name: str, details: str) -> list:
    return [e[details] for e in events if e.get("Name") == name and details in e]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A chained invoke whose target function raises is recorded in the durable execution's
    history with the target's error type and message, beside a succeeding chained invoke
    of the same target that records its result.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    prefix = ctx.unique_name("sim2real-durchain-")
    callee, caller = f"{prefix}-callee", f"{prefix}-caller"

    role_arn = _role(ctx, iam, prefix)
    _function(ctx, lam, logs, callee, role_arn, _CALLEE)
    version = lam.publish_version(FunctionName=callee)
    target = version["FunctionArn"]
    _function(ctx, lam, logs, caller, role_arn, _CALLER,
              DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1})

    execution_name = ctx.unique_name("chain-")
    accepted = lam.invoke(
        FunctionName=caller, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=execution_name, Payload=json.dumps({"target": target}).encode(),
    )
    assert accepted["StatusCode"] == 202, f"Event invoke answered {accepted['StatusCode']!r}"
    arn = accepted["DurableExecutionArn"]
    done = _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                 lambda e: e["Status"] in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"),
                 budget_s=180, what="a terminal status for the calling execution")
    assert done["Status"] == "SUCCEEDED", (
        f"calling execution ended {done['Status']!r}: {done.get('Error')!r}")
    result = json.loads(done["Result"])
    assert result["good"] == {"reserved": 6}, f"the succeeding chained invoke returned {result!r}"
    assert result["caught"], f"the failing chained invoke raised nothing in the caller: {result!r}"

    events = _history(lam, arn)
    succeeded = _named(events, "reserve-three", "ChainedInvokeSucceededDetails")
    assert len(succeeded) == 1, (
        f"expected one succeeded chained invoke for the positive call, saw {len(succeeded)}: "
        f"{[e.get('EventType') for e in events]!r}")
    assert json.loads(succeeded[0]["Result"]["Payload"]) == {"reserved": 6}, (
        f"succeeded chained invoke recorded {succeeded[0]!r}")

    failed = _named(events, "reserve-negative", "ChainedInvokeFailedDetails")
    assert len(failed) == 1, (
        f"expected one failed chained invoke for the refused call, saw {len(failed)}: "
        f"{[e.get('EventType') for e in events]!r}")
    payload = failed[0]["Error"]["Payload"]
    got = (payload.get("ErrorType"), payload.get("ErrorMessage"))
    assert got == ("ValueError", _REFUSAL), f"failed chained invoke recorded {got!r}"
    assert _named(events, "reserve-negative", "ChainedInvokeSucceededDetails") == [], (
        "the refused chained invoke is also recorded as succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
