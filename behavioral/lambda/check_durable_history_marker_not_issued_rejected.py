"""durable-history-marker-not-issued-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-history-marker-not-issued-rejected"
GROUP = "durable-execution-history"
SERVICES = ["lambda"]

_HANDLER = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def square(step_context, n):
    return n * n


@durable_execution
def handler(event, context: DurableContext):
    values = [context.step(square(n), name=f"square-{n}") for n in event["values"]]
    return {"sum": sum(values)}
"""
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            assert time.monotonic() < deadline, f"log group {name} kept reappearing"
            time.sleep(2)


def _make_function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction with durable execution on, retrying only while the role is not assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="main.handler", Code={"ZipFile": _zip(_HANDLER)},
                MemorySize=256, Timeout=30, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            assert attempt < 9, f"role still not assumable: {err['Message']!r}"
            time.sleep(pause)  # IAM propagation has no readable state
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _finished(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 90))
    while True:
        try:
            state = lam.get_durable_execution(DurableExecutionArn=arn)
            if state["Status"] in _DONE:
                return state
        except ClientError as exc:
            # a just-started execution may not be readable yet
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        assert time.monotonic() < deadline, "the durable execution did not finish in time"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDurableExecutionHistory pages a finished execution by the NextMarker it issued, and
    refuses a Marker it never issued with InvalidParameterValueException.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-dxmark-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-dxmark-")
    iam.put_role_policy(RoleName=role, PolicyName="durable-state", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*",
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-state"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(ctx, lam, fn, role_arn)

    run_name = ctx.unique_name("squares-")
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"values": [2, 3, 4]}).encode(),
        DurableExecutionName=run_name,
    )
    arn = started["DurableExecutionArn"]
    partition = role_arn.split(":")[1]
    shape = re.compile(
        rf"arn:{re.escape(partition)}:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":function:{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(run_name)}"
        r"/[a-zA-Z0-9_-]+"
    )
    assert shape.fullmatch(arn), (
        f"the invoke issued DurableExecutionArn {arn.replace(ctx.account, '<account>')!r}, "
        f"expected the function's $LATEST "
        f"durable-execution ARN for execution {run_name!r}"
    )
    final = _finished(ctx, lam, arn)
    assert final["Status"] == "SUCCEEDED", f"the durable execution ended {final['Status']!r}"
    assert json.loads(final["Result"]) == {"sum": 29}, f"execution result {final.get('Result')!r}"

    whole = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=1000)
    ids = [e["EventId"] for e in whole["Events"]]
    assert len(ids) >= 3, f"a three-step execution has only events {ids!r}"

    first = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=2)
    marker = first.get("NextMarker")
    assert [e["EventId"] for e in first["Events"]] == ids[:2], (
        f"the first page held {[e['EventId'] for e in first['Events']]!r}, expected {ids[:2]!r}"
    )
    assert marker, f"a first page of 2 out of {len(ids)} events carried no NextMarker"
    second = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=2, Marker=marker)
    assert [e["EventId"] for e in second["Events"]] == ids[2:4], (
        f"the issued marker led to {[e['EventId'] for e in second['Events']]!r}, "
        f"expected {ids[2:4]!r}"
    )

    forged = "bm90LWEtbWFya2VyLWlzc3VlZC1oZXJl"
    got = _refusal(lambda: lam.get_durable_execution_history(
        DurableExecutionArn=arn, MaxItems=2, Marker=forged))
    expected = ("InvalidParameterValueException", "Invalid Marker")
    assert got == expected, f"a Marker never issued was answered {got!r}, expected {expected!r}"

    # the refusal leaves the issued marker usable
    replay = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=2, Marker=marker)
    assert [e["EventId"] for e in replay["Events"]] == ids[2:4], (
        f"the issued marker now leads to {[e['EventId'] for e in replay['Events']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
