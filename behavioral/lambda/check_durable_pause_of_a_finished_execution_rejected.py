"""durable-pause-of-a-finished-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-pause-of-a-finished-execution-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    got = context.wait_for_callback(
        _hand_off, name="await-signal",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    if isinstance(got, bytes):
        got = got.decode("utf-8")
    return {"label": event["label"], "signal": got}
'''

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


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


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]


def _poll_status(lam, arn: str, wanted: set, what: str, budget_s: float = 180.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(lam, arn)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: status still {status!r} after {budget_s}s, wanted {sorted(wanted)}")
        time.sleep(2)


def _stop_if_running(lam, arn: str) -> None:
    """Stop an execution the check left waiting, so the function's deletion strands nothing."""
    try:
        if _status(lam, arn) in _DONE:
            return
        lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _callback_id(lam, arn: str, budget_s: float = 180.0) -> str:
    """The CallbackId the execution's history records once it reaches its callback."""
    deadline = time.monotonic() + budget_s
    while True:
        events: list = []
        kwargs = {"DurableExecutionArn": arn, "MaxItems": 1000}
        while True:
            try:
                page = lam.get_durable_execution_history(**kwargs)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                break
            events.extend(page.get("Events", []))
            if not page.get("NextMarker"):
                break
            kwargs["Marker"] = page["NextMarker"]
        for ev in events:
            if ev.get("CallbackStartedDetails"):
                return ev["CallbackStartedDetails"]["CallbackId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no CallbackStartedDetails event in {budget_s}s ({len(events)} events)")
        time.sleep(2)


def _start(ctx, lam, fn: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-{label}-")
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps({"label": label}).encode(), DurableExecutionName=name)
    assert resp["StatusCode"] == 202, f"the asynchronous start answered {resp['StatusCode']}, expected 202"
    arn = resp.get("DurableExecutionArn")
    deadline = time.monotonic() + 60
    while not arn:
        found = lam.list_durable_executions_by_function(FunctionName=fn, DurableExecutionName=name)
        arn = next((e["DurableExecutionArn"] for e in found.get("DurableExecutions", [])), None)
        if not arn and time.monotonic() > deadline:
            raise AssertionError(f"the execution started as {label!r} never listed")
        if not arn:
            time.sleep(2)
    ctx.on_cleanup(lambda a=arn: _stop_if_running(lam, a))
    return arn


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PauseDurableExecution of an execution that already succeeded is refused and leaves it
    SUCCEEDED, while the same call pauses a twin that is still waiting on its callback.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PauseDurableExecution.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-dpfin-")

    role = f"{fn}-role"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    checkpoint = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(checkpoint))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while (state := lam.get_function_configuration(FunctionName=fn)["State"]) != "Active":
        if state == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function settled {state!r}, expected Active")
        time.sleep(2)

    finished = _start(ctx, lam, fn, "finished")
    waiting = _start(ctx, lam, fn, "waiting")
    lam.send_durable_execution_callback_success(CallbackId=_callback_id(lam, finished), Result=b'"go"')
    done = _poll_status(lam, finished, _DONE, "the signalled execution finishing")
    assert done == "SUCCEEDED", f"the signalled execution finished {done!r}, expected SUCCEEDED"
    _callback_id(lam, waiting)

    # Legal neighbour: the identical call on an execution still waiting is accepted and pauses it.
    lam.pause_durable_execution(DurableExecutionArn=waiting, Reason="neighbour")
    paused = _poll_status(lam, waiting, {"PAUSED"} | _DONE, "pausing the waiting execution")
    assert paused == "PAUSED", f"the waiting execution read {paused!r} after the pause, expected PAUSED"

    code, msg = _refusal(lambda: lam.pause_durable_execution(DurableExecutionArn=finished, Reason="late"))
    assert (code, msg) == ("ResourceConflictException", "Durable Execution is in a terminal state and cannot be paused."), (
        f"pausing a SUCCEEDED execution answered {code!r} {msg!r}"
    )
    after = lam.get_durable_execution(DurableExecutionArn=finished, IncludeExecutionData=True)
    assert after["Status"] == "SUCCEEDED", f"the refused pause moved the execution to {after['Status']!r}"
    assert json.loads(after["Result"]) == {"label": "finished", "signal": '"go"'}, (
        f"the refused pause changed the stored result to {after.get('Result')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
