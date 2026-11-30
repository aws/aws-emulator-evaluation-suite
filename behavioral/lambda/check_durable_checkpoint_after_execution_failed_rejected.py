"""durable-checkpoint-after-execution-failed-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-checkpoint-after-execution-failed-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_HANDLER = '''
import json

import boto3
from botocore.exceptions import ClientError

lam = boto3.client("lambda")


def _refused(call, **kw):
    try:
        call(**kw)
    except ClientError as exc:
        return [exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")]
    return None


def handler(event, context):
    arn = event["DurableExecutionArn"]
    opening = event["CheckpointToken"]
    begun = lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=opening,
        Updates=[{"Id": "pack-1", "Type": "STEP", "Action": "START", "Name": "pack"}])
    packed = lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=begun["CheckpointToken"],
        Updates=[{"Id": "pack-1", "Type": "STEP", "Action": "SUCCEED", "Payload": json.dumps("boxed")}])
    last = packed["CheckpointToken"]
    # A token already spent, while the execution still runs.
    stale = _refused(lam.checkpoint_durable_execution, DurableExecutionArn=arn, CheckpointToken=opening,
                     Updates=[{"Id": "pack-0", "Type": "STEP", "Action": "START", "Name": "repack"}])
    stale_read = _refused(lam.get_durable_execution_state, DurableExecutionArn=arn, CheckpointToken=opening)
    # The last token, read with just before the handler returns: it is still current.
    state = lam.get_durable_execution_state(DurableExecutionArn=arn, CheckpointToken=last)
    ops = sorted([o["Id"], o.get("Status")] for o in state.get("Operations", []))
    report = {"token": last, "stale": stale, "stale_read": stale_read, "ops": ops}
    return {"Status": "FAILED", "Error": {"ErrorType": "PackingHalted", "ErrorMessage": "label printer offline",
                                          "ErrorData": json.dumps(report)}}
'''

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget(ctx, want_s: float) -> float:
    """A wait no longer than ``want_s`` and never past the run's remaining time."""
    return max(5.0, min(want_s, _time_left(ctx) - 30.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("packing.py", _HANDLER)
    return buf.getvalue()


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
                    budget_s: float = 60.0) -> None:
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


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only the durable checkpoint calls on this one function."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dlate-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))
    return arn


def _settle_executions(lam, arns: list) -> None:
    """Stop any execution still running and wait until each one is terminal."""
    for arn in arns:
        deadline = time.monotonic() + 60.0
        while True:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
            if status in _TERMINAL:
                break
            if status == "RUNNING":
                lam.stop_durable_execution(DurableExecutionArn=arn)
            if time.monotonic() > deadline:
                raise AssertionError(f"execution still {status!r} after 60s of cleanup")
            time.sleep(2)


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="packing.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"function never became Active: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} at the deadline"
        time.sleep(2)


def _arn_shape(ctx, fn: str, execution: str):
    """The durable execution ARN of ``execution`` on ``$LATEST`` of this account's function ``fn``."""
    return re.compile(rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
                      rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution)}/[A-Za-z0-9_-]+")


def _start(ctx, lam, name: str, execution: str, event: dict) -> str:
    resp = lam.invoke(FunctionName=name, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps(event).encode(), DurableExecutionName=execution)
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn")
    assert isinstance(arn, str) and _arn_shape(ctx, name, execution).fullmatch(arn), (
        f"the durable invoke's DurableExecutionArn does not name this function and execution: "
        f"{'absent' if arn is None else f'{len(arn)} chars'}"
    )
    return arn


def _finish(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 150.0)
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            if got["Status"] in _TERMINAL:
                return got
            state = got["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            state = "not yet visible"
        assert time.monotonic() < deadline, f"execution still {state!r} at the deadline"
        time.sleep(2)


def _history(lam, arn: str, *, newest_first: bool = False) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "MaxItems": 100, "IncludeExecutionData": True,
              "ReverseOrder": newest_first}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` draws; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the checkpoint was accepted: {sorted(out)!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The checkpoint token an execution last received stops working once the execution has ended FAILED:
    a later CheckpointDurableExecution with it is refused and adds no event, though that same token still
    read the state just before the handler returned, when a spent token was already refused.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CheckpointDurableExecution.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-functions.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dlate-fn-")
    role_arn = _make_role(ctx, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)

    started: list = []
    ctx.on_cleanup(lambda: _settle_executions(lam, started))
    arn = _start(ctx, lam, fn, ctx.unique_name("sim2real-dlate-x-"), {"order": "A-17"})
    started.append(arn)
    ended = _finish(ctx, lam, arn)
    assert (ended["Status"], ended["Error"]["ErrorType"], ended["Error"]["ErrorMessage"]) == (
        "FAILED", "PackingHalted", "label printer offline"), f"the execution ended {ended!r}"
    report = json.loads(ended["Error"]["ErrorData"])
    latest = report["token"]
    assert isinstance(latest, str) and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", latest) and latest != arn, (
        f"the handler's last checkpoint token is not a token distinct from the execution ARN "
        f"({type(latest).__name__}, {len(latest) if isinstance(latest, str) else 0} chars)"
    )
    # While the execution ran, a spent token was already refused, but the last token still read its state.
    assert report["stale"] == ["InvalidParameterValueException", "Invalid checkpoint token"], (
        f"a spent token during the run drew {report['stale']!r}"
    )
    assert report["stale_read"] == ["InvalidParameterValueException", "Invalid checkpoint token"], (
        f"reading state with a spent token during the run drew {report['stale_read']!r}"
    )
    assert ["pack-1", "SUCCEEDED"] in report["ops"], (
        f"reading state with the last token during the run returned operations {report['ops']!r}"
    )

    # Positive control: while the execution ran, this token chain checkpointed a whole step.
    before = _history(lam, arn)
    packed = [(e["EventType"], e.get("Name")) for e in before if e["EventType"].startswith("Step")]
    assert packed == [("StepStarted", "pack"), ("StepSucceeded", "pack")], (
        f"the running execution's own checkpoints recorded {packed!r}"
    )

    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=latest,
        Updates=[{"Id": "pack-2", "Type": "STEP", "Action": "START", "Name": "relabel"}]))
    assert got == ("InvalidParameterValueException", "Invalid checkpoint token"), f"a checkpoint after the failure drew {got!r}"

    after = _history(lam, arn)
    assert [e["EventId"] for e in after] == [e["EventId"] for e in before], (
        f"the refused checkpoint changed the history: {[(e['EventType'], e.get('Name')) for e in after]!r}"
    )
    still = lam.get_durable_execution(DurableExecutionArn=arn)
    assert still["Status"] == "FAILED", f"after the refused checkpoint the execution is {still['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
