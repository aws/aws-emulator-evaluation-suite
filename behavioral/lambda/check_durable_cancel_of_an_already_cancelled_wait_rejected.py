"""durable-cancel-of-an-already-cancelled-wait-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-cancel-of-an-already-cancelled-wait-rejected"
GROUP = "state-machine"
SERVICES = ["lambda"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}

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

    push({"Id": "grace-1", "Name": "grace", "Type": "WAIT", "Action": "START",
          "WaitOptions": {"WaitSeconds": 600}})
    push({"Id": "grace-1", "Name": "grace", "Type": "WAIT", "Action": "CANCEL"})
    report = {"again": refused({"Id": "grace-1", "Name": "grace", "Type": "WAIT",
                                "Action": "CANCEL"})}
    push({"Id": "notify-1", "Name": "notify", "Type": "STEP", "Action": "START"})
    push({"Id": "notify-1", "Name": "notify", "Type": "STEP", "Action": "SUCCEED",
          "Payload": json.dumps("sent")})
    return {"Status": "SUCCEEDED", "Result": json.dumps(report)}
'''


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A CANCEL checkpoint for a wait already cancelled is refused with InvalidParameterValueException,
    records no second WaitCancelled, and leaves the token usable for the next step.
    """
    lam = ctx.client("lambda")
    fn = _deploy(ctx, lam, ctx.unique_name("sim2real-dcac-"))
    arn = _start_run(ctx, lam, fn)
    final = _await(lambda: _peek(lam, arn), lambda e: e and e["Status"] in _FINISHED,
                   max(30.0, _left(ctx) - 120.0))
    assert final["Status"] == "SUCCEEDED", (
        f"the guest returns SUCCEEDED, the execution ended {final['Status']!r} "
        f"with {final.get('Error')!r}"
    )
    got = tuple(json.loads(final["Result"])["again"])
    assert got == ("InvalidParameterValueException",
                   "Cannot cancel a WAIT operation that does not exist or has already completed."), (
        f"a second CANCEL of the wait should be refused, got {got!r}"
    )

    events = _events(lam, arn)
    seq = [(e["EventType"], e.get("Id")) for e in events]
    assert [k for k, i in seq if i == "grace-1"] == ["WaitStarted", "WaitCancelled"], (
        f"the first CANCEL should record one WaitCancelled and the refused one nothing, got {seq!r}"
    )
    done = [e for e in events if e["EventType"] == "StepSucceeded"]
    assert [e.get("Id") for e in done] == ["notify-1"], f"the later step should succeed, got {seq!r}"
    assert json.loads(done[0]["StepSucceededDetails"]["Result"]["Payload"]) == "sent", (
        f"the later step's result should be 'sent', got {done[0]['StepSucceededDetails']!r}"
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
