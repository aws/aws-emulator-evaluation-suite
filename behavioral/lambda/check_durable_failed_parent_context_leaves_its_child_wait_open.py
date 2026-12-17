"""durable-failed-parent-context-leaves-its-child-wait-open."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-failed-parent-context-leaves-its-child-wait-open"
GROUP = "state-machine"
SERVICES = ["lambda"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_PARENT_ERROR = {"ErrorType": "LedgerMismatch", "ErrorMessage": "ledger totals disagree"}

# The guest drives the checkpoint protocol by hand: it reads the wait's status before and after its
# context fails, then cancels the wait by its own update and reads it once more.
_GUEST = r'''
import json

import boto3

lam = boto3.client("lambda")


def _status_of(arn, token, op_id):
    marker = None
    while True:
        kw = {"DurableExecutionArn": arn, "CheckpointToken": token}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_state(**kw)
        for op in page["Operations"]:
            if op["Id"] == op_id:
                return op["Status"]
        marker = page.get("NextMarker")
        if not marker:
            return None


def handler(event, context):
    arn = event["DurableExecutionArn"]
    token = event["CheckpointToken"]

    def push(*updates):
        nonlocal token
        token = lam.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=token, Updates=list(updates)
        )["CheckpointToken"]

    push({"Id": "batch-1", "Name": "batch", "Type": "CONTEXT", "Action": "START"})
    push({"Id": "settle-1", "Name": "settle", "Type": "WAIT", "Action": "START",
          "ParentId": "batch-1", "WaitOptions": {"WaitSeconds": 600}})
    report = {"wait_before_parent_failed": _status_of(arn, token, "settle-1")}
    push({"Id": "batch-1", "Name": "batch", "Type": "CONTEXT", "Action": "FAIL",
          "Error": PARENT_ERROR})
    report["parent"] = _status_of(arn, token, "batch-1")
    report["wait_after_parent_failed"] = _status_of(arn, token, "settle-1")
    push({"Id": "settle-1", "Name": "settle", "Type": "WAIT", "Action": "CANCEL",
          "ParentId": "batch-1"})
    report["wait_after_cancel"] = _status_of(arn, token, "settle-1")
    return {"Status": "SUCCEEDED", "Result": json.dumps(report)}
'''.replace("PARENT_ERROR", repr(_PARENT_ERROR))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """Failing a durable context drops its open child wait from the execution state but records no
    WaitCancelled for it; the wait's own later CANCEL records one, carrying none of the parent's error.
    """
    lam = ctx.client("lambda")
    base = ctx.unique_name("sim2real-dfpc-")
    fn = _deploy(ctx, lam, base)

    arn = _start_run(ctx, lam, fn)
    final = _await(lambda: _peek(lam, arn), lambda e: e and e["Status"] in _FINISHED,
                   max(30.0, _left(ctx) - 120.0))
    assert final["Status"] == "SUCCEEDED", (
        f"the guest returns SUCCEEDED, the execution ended {final['Status']!r} "
        f"with {final.get('Error')!r}"
    )
    report = json.loads(final["Result"])
    expected = {"wait_before_parent_failed": "STARTED", "parent": "FAILED",
                "wait_after_parent_failed": None, "wait_after_cancel": None}
    assert report == expected, (
        f"the state should list the wait STARTED, then only its FAILED parent, got {report!r}"
    )

    events = _events(lam, arn)
    seq = [(e["EventType"], e.get("Id")) for e in events]
    mine = [e for e in events if e.get("Id") == "settle-1"]
    assert [e["EventType"] for e in mine] == ["WaitStarted", "WaitCancelled"], (
        f"the child wait should be recorded started, then cancelled once, got {seq!r}"
    )
    assert [e.get("ParentId") for e in mine] == ["batch-1", "batch-1"], (
        f"both wait events should name the context as parent, got {[e.get('ParentId') for e in mine]!r}"
    )
    failed = [e for e in events if e["EventType"] == "ContextFailed"]
    assert [e.get("Id") for e in failed] == ["batch-1"], f"one ContextFailed expected, got {seq!r}"
    assert failed[0]["ContextFailedDetails"]["Error"]["Payload"] == _PARENT_ERROR, (
        f"ContextFailed should carry {_PARENT_ERROR!r}, got {failed[0]['ContextFailedDetails']!r}"
    )
    order = [e["EventId"] for e in (failed[0], mine[1])]
    assert order == sorted(order), f"WaitCancelled should follow ContextFailed, got ids {order!r}"
    assert mine[1]["WaitCancelledDetails"] == {}, (
        f"the cancelled wait should carry no error of its parent, got {mine[1]['WaitCancelledDetails']!r}"
    )
    assert seq[-1][0] == "ExecutionSucceeded" and ("WaitSucceeded", "settle-1") not in seq, (
        f"the wait never completes and the guest's return ends the run, got {seq!r}"
    )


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
