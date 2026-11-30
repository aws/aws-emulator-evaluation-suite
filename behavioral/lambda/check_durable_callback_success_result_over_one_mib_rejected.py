"""durable-callback-success-result-over-one-mib-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-success-result-over-one-mib-rejected"
GROUP = "durable-callbacks"
SERVICES = ["lambda"]

_LIMIT = 1048576

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _submitter(callback_id, step_context):
    return None


@durable_execution
def lambda_handler(event, context: DurableContext):
    payload = context.wait_for_callback(
        _submitter,
        name="size-gate",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    if isinstance(payload, str):
        payload = payload.encode("ascii")
    return {"received_bytes": len(payload), "distinct": sorted(set(payload.decode("ascii")))}
'''

_DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _wait_for(read, done, *, budget_s: float, every_s: float):
    """Call ``read`` until ``done(value)``; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(every_s)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume, carrying the managed durable-execution policy."""
    name = ctx.unique_name("sim2real-dcbsz-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # IAM propagation exposes no condition to poll.
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("the execution role never became assumable by Lambda")


def _callback_id(lam, arn: str) -> str:
    """The CallbackId the execution's history reports once it waits on the callback."""

    def read():
        try:
            events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        ids = [e["CallbackStartedDetails"]["CallbackId"] for e in events
               if e.get("CallbackStartedDetails", {}).get("CallbackId")]
        return ids[0] if ids else None

    return _wait_for(read, lambda v: v is not None, budget_s=240, every_s=4)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A success callback whose Result is one byte over 1 MiB is refused and resolves nothing;
    a Result of exactly 1 MiB is accepted and reaches the resumed function byte for byte.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dcbsz-")

    role_arn = _execution_role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.lambda_handler",
        Code={"ZipFile": _package(_SOURCE)}, Timeout=60, MemorySize=256,
        DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b"{}", DurableExecutionName=ctx.unique_name("size-gate-"))
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    callback_id = _callback_id(lam, arn)

    over = _refusal(lambda: lam.send_durable_execution_callback_success(
        CallbackId=callback_id, Result=b"y" * (_LIMIT + 1)))
    assert over == ("ValidationException", (
        "1 validation error detected: Value at 'result' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )), f"a {_LIMIT + 1}-byte Result answered {over!r}"

    waiting = lam.get_durable_execution(DurableExecutionArn=arn)
    assert waiting["Status"] == "RUNNING", (
        f"the refused callback must leave the execution waiting; status is {waiting['Status']!r}"
    )

    lam.send_durable_execution_callback_success(CallbackId=callback_id, Result=b"z" * _LIMIT)
    final = _wait_for(
        lambda: lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True),
        lambda e: e["Status"] in _TERMINAL, budget_s=180, every_s=3,
    )
    assert final["Status"] == "SUCCEEDED", (
        f"the accepted callback must complete the execution; got {final['Status']!r} "
        f"with error {final.get('Error')!r}"
    )
    returned = json.loads(final["Result"])
    assert returned == {"received_bytes": _LIMIT, "distinct": ["z"]}, (
        f"the resumed function must see the accepted {_LIMIT} bytes of 'z' only; it returned "
        f"{returned!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
