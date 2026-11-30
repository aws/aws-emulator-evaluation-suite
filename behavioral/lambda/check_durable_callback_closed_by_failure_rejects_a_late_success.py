"""durable-callback-closed-by-failure-rejects-a-late-success."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-closed-by-failure-rejects-a-late-success"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_CLOSED = "The callback is either timed out or already completed"

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.exceptions import CallbackError


@durable_execution
def handler(event, context: DurableContext):
    signal = context.create_callback(name="external-signal")
    try:
        value = signal.result()
    except CallbackError:
        return {"outcome": "rejected"}
    return {"outcome": "accepted", "value": value.decode() if isinstance(value, bytes) else value}
'''


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a callback is failed, a later success for it is refused as already completed and does
    not change the outcome, while an open callback of the same function still accepts success.

    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/callback/
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-latecb-")
    _deploy(ctx, lam, fn)

    closed_arn = _begin(ctx, lam, fn, ctx.unique_name("sim2real-closed-"))
    open_arn = _begin(ctx, lam, fn, ctx.unique_name("sim2real-open-"))
    closed_cb = _await_callback(ctx, lam, closed_arn)
    open_cb = _await_callback(ctx, lam, open_arn)

    lam.send_durable_execution_callback_failure(
        CallbackId=closed_cb, Error={"ErrorType": "Withdrawn", "ErrorMessage": "request withdrawn"})
    first = _terminal(ctx, lam, closed_arn)
    assert (first["Status"], json.loads(first["Result"])) == ("SUCCEEDED", {"outcome": "rejected"}), (
        f"failed callback led to {first['Status']!r} {first.get('Result')!r}")

    late = b'"too late"'
    code, msg = _refused(lambda: lam.send_durable_execution_callback_success(
        CallbackId=closed_cb, Result=late))
    assert (code, msg) == ("CallbackTimeoutException", _CLOSED), (
        f"a success after the failure answered {code!r}: {msg!r}")

    after = lam.get_durable_execution(DurableExecutionArn=closed_arn, IncludeExecutionData=True)
    assert (after["Status"], after["Result"]) == ("SUCCEEDED", first["Result"]), (
        f"refused success changed the execution to {after['Status']!r} {after.get('Result')!r}")
    types = [e["EventType"] for e in _events(lam, closed_arn)]
    assert types.count("CallbackFailed") == 1 and "CallbackSucceeded" not in types, (
        f"history after the refused success holds {types!r}")

    lam.send_durable_execution_callback_success(CallbackId=open_cb, Result=late)
    ok = _terminal(ctx, lam, open_arn)
    assert (ok["Status"], json.loads(ok["Result"])) == (
        "SUCCEEDED", {"outcome": "accepted", "value": "\"too late\""}), (
        f"open callback given the same success ended {ok['Status']!r} {ok.get('Result')!r}")


def _deploy(ctx, lam, fn: str) -> None:
    """The durable workflow, on a role allowed to checkpoint this function and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-latecb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scope = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"
    iam.put_role_policy(RoleName=role, PolicyName="durable-state", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": scope, "Action": [
            "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-state"), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _WORKFLOW)
    spec = dict(FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="flow.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
    for attempt in range(10):
        try:
            lam.create_function(**spec)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh role can be refused until IAM propagates it.
            if attempt == 9 or err["Code"] != "InvalidParameterValueException" or (
                    "assumed" not in err.get("Message", "")):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn),
           lambda c: c.get("State") in ("Active", "Failed"), 120, f"{fn} is created")


def _begin(ctx, lam, fn: str, name: str) -> str:
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      DurableExecutionName=name, Payload=b"{}")
    arn = resp.get("DurableExecutionArn")
    assert arn, f"durable start answered {resp['StatusCode']!r} without an execution ARN"
    ctx.on_cleanup(lambda a=arn: _halt(lam, a))
    return arn


def _halt(lam, arn: str) -> None:
    """Stop an execution left running, so the function is deleted with nothing in flight."""
    try:
        if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] == "RUNNING":
            lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_callback(ctx, lam, arn: str) -> str:
    def opened():
        hits = [e["CallbackStartedDetails"]["CallbackId"] for e in _events(lam, arn)
                if e["EventType"] == "CallbackStarted"]
        return hits[0] if hits else None

    return _until(opened, bool, _window(ctx), "the workflow opens its callback")


def _terminal(ctx, lam, arn: str) -> dict:
    return _until(lambda: lam.get_durable_execution(DurableExecutionArn=arn,
                                                    IncludeExecutionData=True),
                  lambda d: d["Status"] != "RUNNING", _window(ctx), "the execution finishes")


def _events(lam, arn: str) -> list:
    out, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "MaxItems": 100}
        if marker:
            args["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**args)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out


def _refused(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the late success was accepted: {out.get('ResponseMetadata', {})!r}")


def _window(ctx) -> float:
    left = ctx.time_left()
    return 240.0 if left is None else max(30.0, min(240.0, left - 60.0))


def _until(read, ok, timeout_s: float, what: str):
    """``read()`` until ``ok(value)``; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"waited {timeout_s:.0f}s and {what} did not happen: {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
