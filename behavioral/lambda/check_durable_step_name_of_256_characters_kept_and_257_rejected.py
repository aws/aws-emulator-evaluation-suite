"""durable-step-name-of-256-characters-kept-and-257-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-step-name-of-256-characters-kept-and-257-rejected"
GROUP = "durable-executions"
SERVICES = ["lambda"]

NAME_LIMIT = 256
SETUP_WAIT_S = 120

# The step takes its name from the event, so the workflow's own checkpoint carries that Name.
_WORKFLOW = """
from aws_durable_execution_sdk_python import durable_execution


@durable_execution
def handler(event, context):
    label = event["label"]
    measured = context.step(lambda step_context: len(label), name=label)
    return {"measured": measured}
"""

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the checkpoint was accepted, answering {result!r}")


def _window_s(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` nor than the runner's remaining time less 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(2.0, min(cap_s, left - 10.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", _WORKFLOW)
    return buf.getvalue()


def _execution_role(ctx, fn: str) -> str:
    """A role allowed exactly the two durable-execution actions on ``fn``'s qualified ARNs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durname-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ASSUME,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable-state", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-state"), "NoSuchEntity"))
    return arn


def _create_workflow(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the new role cannot yet be assumed."""
    deadline = time.monotonic() + _window_s(ctx, SETUP_WAIT_S)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="workflow.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 60, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            assumable = not (err["Code"] == "InvalidParameterValueException"
                             and "cannot be assumed" in err["Message"])
            if assumable or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(_window_s(ctx, SETUP_WAIT_S) // 2))})


def _history(lam, execution: str) -> list[dict]:
    events: list[dict] = []
    kwargs = {"DurableExecutionArn": execution}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable step named with exactly 256 characters is checkpointed and kept under that name,
    while CheckpointDurableExecution refuses an update Name of 257 characters and the history holds.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_OperationUpdate.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-durname-")
    role_arn = _execution_role(ctx, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_workflow(ctx, lam, fn, role_arn)

    at_limit = ("step label " * 26)[:NAME_LIMIT]
    assert len(at_limit) == NAME_LIMIT, f"the label is {len(at_limit)} characters"
    out = lam.invoke(FunctionName=fn, Qualifier="$LATEST",
                     Payload=json.dumps({"label": at_limit}).encode())
    result = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"the workflow answered {out['StatusCode']!r} {out.get('FunctionError')!r}: {result!r}"
    )
    assert result == {"measured": NAME_LIMIT}, f"the workflow returned {result!r}"
    execution = out["DurableExecutionArn"]

    before = _history(lam, execution)
    step_names = {e.get("Name") for e in before if e["EventType"].startswith("Step")}
    assert step_names == {at_limit}, (
        f"the history's step events carry names {sorted(map(repr, step_names))}, "
        f"expected only the {NAME_LIMIT}-character label"
    )

    over = at_limit + "x"
    token = base64.b64encode(b"checkpoint token the caller made up").decode("ascii")
    got = _refused(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=execution, CheckpointToken=token,
        Updates=[{"Id": "over-limit-step", "Name": over, "Type": "STEP", "Action": "START"}],
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'updates.1.member.name' failed to "
        f"satisfy constraint: Member must have length less than or equal to {NAME_LIMIT}",
    )
    assert got == want, f"a {NAME_LIMIT + 1}-character update Name answered {got!r}"

    after = _history(lam, execution)
    assert after == before, (
        f"the refused checkpoint changed the history: {len(before)} events before, "
        f"{len(after)} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
