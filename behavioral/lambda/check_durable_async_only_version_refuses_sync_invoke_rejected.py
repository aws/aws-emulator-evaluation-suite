"""durable-async-only-version-refuses-sync-invoke-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-async-only-version-refuses-sync-invoke-rejected"
GROUP = "invocation-mode"
SERVICES = ["lambda"]

# Past the 30-minute bound on a synchronous durable invocation, and exactly at it.
_ASYNC_ONLY_TIMEOUT_S = 3600
_SYNC_CAPABLE_TIMEOUT_S = 1800

_REFUSAL = (
    "InvalidParameterValueException",
    "You cannot synchronously invoke a durable function with an executionTimeout greater than "
    "30 minutes.",
)

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"seen": event.get("marker")}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")

_VERSION = re.compile(r"^\d+$")


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return out.getvalue()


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an answer instead of a refusal raises."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a refusal, got StatusCode {resp.get('StatusCode')!r} "
        f"FunctionError {resp.get('FunctionError')!r}")


def _named(lam, fn: str, name: str) -> list:
    """Durable executions of ``fn`` called ``name``, every page read."""
    found, marker = [], None
    while True:
        # The name filter is refused beside a Qualifier, so the list spans every version.
        kwargs = {"FunctionName": fn, "DurableExecutionName": name}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found += [e for e in page["DurableExecutions"]
                  if e["DurableExecutionName"] == name]
        marker = page.get("NextMarker")
        if not marker:
            return found


def _until(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, fn: str) -> str:
    name = ctx.unique_name("sim2real-durasync-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # Only the durable state calls: without log permissions the function creates no log group.
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="durable-state",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-state"),
        "NoSuchEntity"))
    return arn


def _create(ctx, lam, fn: str, role_arn: str) -> str:
    """Create ``fn`` published as its first version and return that version."""
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128, Publish=True,
                DurableConfig={"ExecutionTimeout": _ASYNC_ONLY_TIMEOUT_S,
                               "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            return made["Version"]
        except ClientError as exc:
            # A new role is refused until IAM makes it assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("create_function retries ended without an answer")


def _sync(lam, fn: str, version: str, name: str, marker: str):
    return lam.invoke(FunctionName=fn, Qualifier=version, InvocationType="RequestResponse",
                      DurableExecutionName=name,
                      Payload=json.dumps({"marker": marker}).encode())


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A published durable version whose execution timeout passes 30 minutes refuses synchronous
    invokes, starting nothing, yet runs Event invokes and answers DryRun; a version published at
    30 minutes runs synchronously, and the earlier version keeps refusing.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-durasync-")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 90.0))

    role_arn = _role(ctx, iam, fn)
    long_version = _create(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert long_version == "1", f"the first publish of a new function is version {long_version!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=long_version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Positive control on the same version: an Event invoke starts an execution that succeeds.
    event_name, event_marker = ctx.unique_name("ev-"), ctx.unique_name("m-")
    sent_at = time.monotonic()
    queued = lam.invoke(FunctionName=fn, Qualifier=long_version, InvocationType="Event",
                        DurableExecutionName=event_name,
                        Payload=json.dumps({"marker": event_marker}).encode())
    assert queued["StatusCode"] == 202, f"Event invoke answered {queued['StatusCode']!r}"
    listed = _until(lambda: _named(lam, fn, event_name), bool,
                    "the Event invoke's execution", budget)
    latency = time.monotonic() - sent_at
    execution_arn = listed[0]["DurableExecutionArn"]
    arn_shape = re.compile(
        re.escape(f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{long_version}"
                  f"/durable-execution/{event_name}/") + r"[a-zA-Z0-9_-]+$")
    assert arn_shape.match(execution_arn), (
        f"the Event execution is listed under ARN {execution_arn!r}")
    ended = _until(
        lambda: lam.get_durable_execution(DurableExecutionArn=execution_arn),
        lambda e: e["Status"] in _TERMINAL, "a terminal status for the Event execution", budget)
    assert ended["Status"] == "SUCCEEDED", f"the Event execution ended {ended['Status']!r}"
    assert json.loads(ended["Result"]) == {"seen": event_marker}, (
        f"the Event execution returned {ended.get('Result')!r}")

    dry = lam.invoke(FunctionName=fn, Qualifier=long_version, InvocationType="DryRun")
    assert dry["StatusCode"] == 204, f"DryRun answered {dry['StatusCode']!r}, not 204"
    assert "FunctionError" not in dry, f"DryRun reported a function error {dry['FunctionError']!r}"

    refused_name = ctx.unique_name("rr-")
    got = _refusal(lambda: _sync(lam, fn, long_version, refused_name, "refused"))
    assert got == _REFUSAL, f"a synchronous invoke of the long version was answered {got!r}"

    # The refused name stays unused for three times the control's own listing latency.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    stray: list = []
    while not stray and time.monotonic() < deadline:
        stray = _named(lam, fn, refused_name)
        time.sleep(2)
    assert stray == [], f"the refused synchronous invoke started executions {stray!r}"

    # Legal neighbour: the same code published at exactly 30 minutes runs synchronously.
    lam.update_function_configuration(
        FunctionName=fn,
        DurableConfig={"ExecutionTimeout": _SYNC_CAPABLE_TIMEOUT_S, "RetentionPeriodInDays": 1})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    short_version = lam.publish_version(FunctionName=fn)["Version"]
    assert _VERSION.match(short_version) and int(short_version) > int(long_version), (
        f"publishing after the update answered version {short_version!r}")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=short_version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    sync_name, sync_marker = ctx.unique_name("ok-"), ctx.unique_name("m-")
    answered = _sync(lam, fn, short_version, sync_name, sync_marker)
    body = answered["Payload"].read()
    assert answered["StatusCode"] == 200, f"the 30-minute version answered {answered['StatusCode']!r}"
    assert "FunctionError" not in answered, f"the 30-minute version errored: {body!r}"
    assert json.loads(body) == {"seen": sync_marker}, f"the synchronous invoke returned {body!r}"
    assert answered.get("ExecutedVersion") == short_version, (
        f"the synchronous invoke ran version {answered.get('ExecutedVersion')!r}")

    # A version's execution timeout is fixed at publish: the first version still refuses.
    again = _refusal(lambda: _sync(lam, fn, long_version, ctx.unique_name("rr-"), "again"))
    assert again == _REFUSAL, f"the long version, after a later publish, answered {again!r}"
    frozen = lam.get_function_configuration(FunctionName=fn, Qualifier=long_version)
    assert frozen["DurableConfig"]["ExecutionTimeout"] == _ASYNC_ONLY_TIMEOUT_S, (
        f"version {long_version!r} reads DurableConfig {frozen['DurableConfig']!r}")
    ran = _until(lambda: _named(lam, fn, sync_name),
                 lambda v: len(v) == 1 and v[0]["Status"] in _TERMINAL,
                 "a terminal listed status for the synchronous execution", budget)
    assert ran[0]["Status"] == "SUCCEEDED", f"the synchronous execution is listed {ran[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
