"""durable-list-unknown-status-filter-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-list-unknown-status-filter-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def doubled(step_context, value):
    return value * 2


@durable_execution
def handler(event, context: DurableContext):
    return {"doubled": context.step(doubled(event["value"]))}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("worker.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-dlist-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, iam, logs) -> str:
    role_arn = _role(ctx, iam)
    name = ctx.unique_name("sim2real-dlist-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="worker.handler", Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "role" not in msg:
                raise
            if attempt == 7:
                raise
            # a just-created role can take a few seconds before Lambda may assume it
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name


def _listed(lam, name: str, statuses: list[str]) -> list[str]:
    arns: list[str] = []
    marker = None
    while True:
        kwargs = {"FunctionName": name, "Statuses": statuses}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        arns.extend(e["DurableExecutionArn"] for e in page["DurableExecutions"])
        marker = page.get("NextMarker")
        if not marker:
            return arns


def _until(observe, what: str, budget_s: float = 150.0):
    deadline = time.monotonic() + budget_s
    while True:
        result = observe()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s")
        time.sleep(3)


@tags("axis:rejection", "cap:c3","concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Listing a function's durable executions filters on known execution statuses only: a
    finished execution is found under SUCCEEDED, absent under RUNNING; an unknown status is refused.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = _durable_function(ctx, lam, iam, logs)

    execution = ctx.unique_name("sim2real-dlist-run-")
    sent = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"value": 21}).encode(), DurableExecutionName=execution,
    )
    assert sent["StatusCode"] == 202, f"asynchronous invoke answered {sent['StatusCode']!r}"

    arn = _until(
        lambda: next(iter(_listed(lam, name, ["SUCCEEDED"])), None),
        "the execution listing under SUCCEEDED",
    )
    detail = lam.get_durable_execution(DurableExecutionArn=arn)
    assert detail["DurableExecutionName"] == execution, (
        f"the SUCCEEDED execution is named {detail['DurableExecutionName']!r}, expected {execution!r}"
    )
    assert detail["Status"] == "SUCCEEDED", f"GetDurableExecution says {detail['Status']!r}"
    assert json.loads(detail["Result"]) == {"doubled": 42}, f"result was {detail.get('Result')!r}"

    running = _listed(lam, name, ["RUNNING"])
    assert arn not in running, "the finished execution is also listed under RUNNING"
    succeeded = _listed(lam, name, ["SUCCEEDED"])
    assert succeeded == [arn], f"SUCCEEDED lists {len(succeeded)} execution(s), expected 1"

    got = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=name, Statuses=["COMPLETED"]))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[COMPLETED]' at 'statuses' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must satisfy enum value set: "
        "[SUCCEEDED, TIMED_OUT, DELETING, STOPPED, PAUSED, PAUSING, FAILED, RUNNING], "
        "Member must not be null]",
    )
    assert got == want, f"status COMPLETED answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
