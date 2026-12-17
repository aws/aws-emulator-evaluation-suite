"""durable-succeeded-step-closed-again-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-succeeded-step-closed-again-rejected"
GROUP = "state-machine"
SERVICES = ["lambda"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_FAULT = {"ErrorType": "QuotaBreach", "ErrorMessage": "the quota check failed"}

_GUEST = r'''
import json

import boto3
from botocore.exceptions import ClientError

lam = boto3.client("lambda")


def handler(event, context):
    arn = event["DurableExecutionArn"]
    token = event["CheckpointToken"]

    def push(*updates):
        nonlocal token
        token = lam.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=token, Updates=list(updates)
        )["CheckpointToken"]

    def refused(*updates):
        try:
            push(*updates)
        except ClientError as exc:
            return [exc.response["Error"]["Code"], exc.response["Error"]["Message"]]
        return ["accepted", None]

    push({"Id": "tally-1", "Name": "tally", "Type": "STEP", "Action": "START"})
    push({"Id": "tally-1", "Name": "tally", "Type": "STEP", "Action": "SUCCEED",
          "Payload": json.dumps({"total": 42})})
    report = {"again": refused({"Id": "tally-1", "Name": "tally", "Type": "STEP", "Action": "FAIL",
                                "Error": {"ErrorType": "QuotaBreach", "ErrorMessage": "the quota check failed"}})}
    push({"Id": "audit-1", "Name": "audit", "Type": "STEP", "Action": "START"})
    push({"Id": "audit-1", "Name": "audit", "Type": "STEP", "Action": "FAIL", "Error": {"ErrorType": "QuotaBreach", "ErrorMessage": "the quota check failed"}})
    return {"Status": "SUCCEEDED", "Result": json.dumps(report)}
'''


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A FAIL checkpoint for a step that already succeeded is refused with
    InvalidParameterValueException and keeps its result, while FAIL closes a step still started.
    """
    lam = ctx.client("lambda")
    fn = _deploy(ctx, lam, ctx.unique_name("sim2real-dssc-"))
    arn = _start_run(ctx, lam, fn)
    final = _await(lambda: _peek(lam, arn), lambda e: e and e["Status"] in _FINISHED,
                   max(30.0, _left(ctx) - 120.0))
    assert final["Status"] == "SUCCEEDED", (
        f"the guest returns SUCCEEDED, the execution ended {final['Status']!r} "
        f"with {final.get('Error')!r}"
    )
    got = tuple(json.loads(final["Result"])["again"])
    assert got == ("InvalidParameterValueException", "Invalid current STEP state to close."), (
        f"failing the succeeded step should be refused, got {got!r}"
    )

    events = _events(lam, arn)
    seq = [(e["EventType"], e.get("Id")) for e in events]
    assert [k for k, i in seq if i == "tally-1"] == ["StepStarted", "StepSucceeded"], (
        f"the succeeded step should gain no StepFailed, got {seq!r}"
    )
    kept = next(e for e in events if e["EventType"] == "StepSucceeded")
    assert json.loads(kept["StepSucceededDetails"]["Result"]["Payload"]) == {"total": 42}, (
        f"the step should keep its result, got {kept['StepSucceededDetails']!r}"
    )
    failed = [e for e in events if e["EventType"] == "StepFailed"]
    assert [e.get("Id") for e in failed] == ["audit-1"], (
        f"FAIL on a started step should record StepFailed for it alone, got {seq!r}"
    )
    assert failed[0]["StepFailedDetails"]["Error"]["Payload"] == _FAULT, (
        f"StepFailed should carry {_FAULT!r}, got {failed[0]['StepFailedDetails']!r}"
    )
    assert seq[-1][0] == "ExecutionSucceeded", f"the run should end ExecutionSucceeded, got {seq!r}"


def _left(ctx: Any) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else left


def _guarded(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _await(read, ok, limit_s: float):
    """Read until ``ok`` holds, raising with the last read once ``limit_s`` has passed."""
    end = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"not reached within {limit_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _clear_log_group(logs, group: str) -> None:
    """Delete the function's log group until three reads in a row find it gone."""
    end = time.monotonic() + 40.0
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {group} still reappears after 40s")
            time.sleep(2)


def _deploy(ctx: Any, lam, base: str) -> str:
    """A role that may only checkpoint and read state of this function, then the durable function."""
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role, fn = f"{base}-exec", f"{base}-fn"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": [f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}",
                     f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                            "NoSuchEntity"))
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("guest.py", _GUEST)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="guest.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is refused as not assumable until IAM has propagated it.
            if "cannot be assumed" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    conf = _await(lambda: lam.get_function_configuration(FunctionName=fn),
                  lambda c: c["State"] in ("Active", "Failed"), 120.0)
    assert conf["State"] == "Active", f"{fn} became {conf['State']!r}: {conf.get('StateReason')!r}"
    return fn


def _peek(lam, arn: str):
    """The execution, or None while a just-started one is not yet readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _start_run(ctx: Any, lam, fn: str) -> str:
    """Start one asynchronous durable execution and stop it in cleanup if it is still running."""
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      DurableExecutionName=ctx.unique_name("run-"), Payload=b"{}")
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]

    def settle() -> None:
        now = _peek(lam, arn)
        if now and now["Status"] == "RUNNING":
            lam.stop_durable_execution(DurableExecutionArn=arn)
            _await(lambda: _peek(lam, arn), lambda e: e is None or e["Status"] in _FINISHED, 30.0)

    ctx.on_cleanup(settle)
    return arn


def _events(lam, arn: str) -> list[dict]:
    """Every history event of the execution, oldest first."""
    out, marker = [], None
    while True:
        kw = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
