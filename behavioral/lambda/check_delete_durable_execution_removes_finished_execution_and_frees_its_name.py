"""delete-durable-execution-removes-finished-execution-and-frees-its-name."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-durable-execution-removes-finished-execution-and-frees-its-name"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    label = context.step(lambda _: "tagged-" + event["label"], name="tag")
    return {"label": label}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_FINISHED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _budget(ctx, floor_s: float = 30.0, cap_s: float = 240.0) -> float:
    """Seconds one wait may take: what the runner leaves, kept between a floor and a cap."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_role(ctx, fn_name: str) -> str:
    """An execution role that writes logs and may checkpoint its own function's executions."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-dxdel-")
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="checkpoint"), "NoSuchEntity"))
    return arn


def _make_function(ctx) -> str:
    """A durable Python function, Active, with its role and log group torn down after it."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-behav-dxdel-")
    role_arn = _make_role(ctx, fn_name)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    # fixed-wait: IAM exposes no signal that a new role's policies are effective.
    time.sleep(8)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="app.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; retry while IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_name


def _start(ctx, fn_name: str, name: str, payload: dict) -> str:
    """Start a durable execution asynchronously under ``name`` and return its ARN."""
    lam = ctx.client("lambda")
    resp = lam.invoke(
        FunctionName=fn_name,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=name,
        Payload=json.dumps(payload).encode(),
    )
    assert resp["StatusCode"] == 202, f"async durable invoke answered {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn", "")
    want = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:$LATEST/durable-execution/{name}/"
    assert arn.startswith(want) and len(arn) > len(want), (
        f"DurableExecutionArn should be {want}<execution-id>, got {arn!r}")
    return arn


def _wait_finished(ctx, arn: str) -> dict:
    """Poll GetDurableExecution until the execution reaches a terminal status.

    A just-started execution may read as not found until it is visible, so that is waited through.
    """
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _budget(ctx)
    status = "not yet visible"
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            status = got["Status"]
            if status in _FINISHED:
                return got
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} when the wait ran out")
        time.sleep(2)


def _wait_gone(ctx, arn: str) -> tuple[str, str]:
    """Poll GetDurableExecution until it is refused and return that refusal.

    While the delete propagates a read may still show the finished status or DELETING.
    """
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _budget(ctx)
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert got["Status"] in ("SUCCEEDED", "DELETING"), (
            f"a deleted execution should read SUCCEEDED or DELETING until it is gone, "
            f"got {got['Status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {got['Status']!r} when the wait ran out")
        time.sleep(2)


def _listed(lam, fn_name: str, name: str) -> list[str]:
    """ARNs ListDurableExecutionsByFunction returns for one execution name, every page."""
    arns, marker = [], None
    while True:
        kwargs = {"FunctionName": fn_name, "DurableExecutionName": name}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        arns += [e["DurableExecutionArn"] for e in page["DurableExecutions"]]
        marker = page.get("NextMarker")
        if not marker:
            return arns


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """Deleting a finished durable execution removes its record, history and listing entry, a second
    delete is refused as not found, and the freed name starts a new execution under the same ARN.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_function(ctx)
    name = ctx.unique_name("sim2real-run-")

    arn = _start(ctx, fn_name, name, {"label": "first"})
    done = _wait_finished(ctx, arn)
    assert done["Status"] == "SUCCEEDED", f"execution ended {done['Status']!r}, not SUCCEEDED"
    assert json.loads(done["Result"]) == {"label": "tagged-first"}, (
        f"Result should carry the step's output, got {done.get('Result')!r}")

    # The listing is eventually consistent: the finished execution must appear before the delete.
    deadline = time.monotonic() + _budget(ctx)
    while arn not in _listed(lam, fn_name, name):
        assert time.monotonic() < deadline, "the finished execution never listed for its function"
        time.sleep(2)

    # Status is eventually consistent, so a just-finished execution may still conflict briefly.
    for attempt in range(10):
        try:
            deleted = lam.delete_durable_execution(DurableExecutionArn=arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"DeleteDurableExecution answered {deleted['ResponseMetadata']['HTTPStatusCode']!r}, not 202")
    stamp = deleted.get("DeletionRequestTimestamp")
    assert stamp is not None and stamp >= done["EndTimestamp"], (
        f"DeletionRequestTimestamp {stamp!r} should be present and not before the end "
        f"{done['EndTimestamp']!r}")

    gone = ("ResourceNotFoundException", "Durable Execution does not exist")
    got = _wait_gone(ctx, arn)
    assert got == gone, f"GetDurableExecution after delete: expected {gone!r}, got {got!r}"
    got = _error(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn))
    assert got == gone, f"GetDurableExecutionHistory after delete: expected {gone!r}, got {got!r}"
    got = _error(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == gone, f"a second DeleteDurableExecution: expected {gone!r}, got {got!r}"

    deadline = time.monotonic() + _budget(ctx)
    while arn in _listed(lam, fn_name, name):
        assert time.monotonic() < deadline, "the deleted execution is still listed for its function"
        time.sleep(2)

    again = _start(ctx, fn_name, name, {"label": "second"})
    assert again == arn, "a new execution under a freed name should reuse the execution ARN"
    redo = _wait_finished(ctx, again)
    assert redo["Status"] == "SUCCEEDED", f"the reused name's execution ended {redo['Status']!r}"
    assert json.loads(redo["Result"]) == {"label": "tagged-second"}, (
        f"the new execution should run on its own input, got {redo.get('Result')!r}")
    assert redo["StartTimestamp"] > done["EndTimestamp"], (
        "the new execution should start after the deleted one ended, "
        f"got start {redo['StartTimestamp']!r} vs end {done['EndTimestamp']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
