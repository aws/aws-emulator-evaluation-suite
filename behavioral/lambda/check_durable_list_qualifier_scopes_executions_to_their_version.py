"""durable-list-qualifier-scopes-executions-to-their-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-list-qualifier-scopes-executions-to-their-version"
GROUP = "durable-execution"
SERVICES = ["lambda"]

# A durable handler with no operations: each execution ends SUCCEEDED on its first invocation.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"label": event["label"], "version": context.lambda_context.function_version}
'''
_ENDED = ("SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT")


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
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scoped.py", _HANDLER)
    return buf.getvalue()


def _execution_role(ctx, name: str) -> str:
    """A role Lambda assumes, allowed to log into its own group and to checkpoint."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                   "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"), "NoSuchEntity"))
    # fixed-wait: IAM reports no propagation; the create below also retries an unassumable role.
    time.sleep(8)
    return arn


def _create_durable_function(ctx, lam, name: str, role: str) -> None:
    """Create the durable function, retrying only while its new role cannot yet be assumed."""
    backoff = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="scoped.handler", Role=role,
                Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in error.get("Message", "") or attempt == 9):
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stop_unless_ended(lam, arn: str) -> None:
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _ENDED:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _start_and_finish(ctx, lam, fn: str, qualifier: str, execution: str) -> dict:
    """Start one execution on ``qualifier`` and read it once it has SUCCEEDED."""
    started = lam.invoke(FunctionName=fn, Qualifier=qualifier, InvocationType="Event",
                         DurableExecutionName=execution,
                         Payload=json.dumps({"label": execution}).encode())
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_unless_ended(lam, a))
    assert started["StatusCode"] == 202, (
        f"the asynchronous start on {qualifier!r} answered {started['StatusCode']!r}"
    )
    deadline = time.monotonic() + 120
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            # An asynchronous start becomes readable shortly after its 202.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            got = {"Status": "NOT_YET_READABLE"}
        if got["Status"] == "SUCCEEDED":
            return got
        assert got["Status"] not in _ENDED, (
            f"execution {execution!r} ended {got['Status']!r}: {got.get('Error')!r}"
        )
        assert time.monotonic() < deadline, (
            f"execution {execution!r} still {got['Status']!r} after 120s"
        )
        time.sleep(2)


def _names(lam, fn: str, **scope) -> set:
    names, marker = set(), None
    while True:
        page = lam.list_durable_executions_by_function(
            FunctionName=fn, **scope, **({"Marker": marker} if marker else {}))
        names.update(item["DurableExecutionName"] for item in page["DurableExecutions"])
        marker = page.get("NextMarker")
        if not marker:
            return names


def _settles(lam, fn: str, expected: set, budget_s: float, **scope) -> None:
    """Poll the listing until it names exactly ``expected``; raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _names(lam, fn, **scope)
        if names == expected:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListDurableExecutionsByFunction with {scope!r} kept answering {sorted(names)!r}; "
                f"expected exactly {sorted(expected)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Qualifier on the durable-execution listing names only the executions started on that
    version: a published version's runs and $LATEST's runs are listed apart.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListDurableExecutionsByFunction.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dqual-")
    role = _execution_role(ctx, fn)
    group = f"/aws/lambda/{fn}"
    # The role cannot create log groups, so owning this one keeps a late flush from reviving it.
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_durable_function(ctx, lam, fn, role)
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pinned = _start_and_finish(ctx, lam, fn, version, "pinned-run")
    floating = _start_and_finish(ctx, lam, fn, "$LATEST", "floating-run")
    assert json.loads(pinned["Result"]) == {"label": "pinned-run", "version": version}, (
        f"the run started on version {version!r} returned {pinned.get('Result')!r}"
    )
    assert json.loads(floating["Result"]) == {"label": "floating-run", "version": "$LATEST"}, (
        f"the run started on $LATEST returned {floating.get('Result')!r}"
    )
    assert (pinned.get("Version"), floating.get("Version")) == (version, "$LATEST"), (
        f"GetDurableExecution reports versions {(pinned.get('Version'), floating.get('Version'))!r}"
        f" for the runs started on {(version, '$LATEST')!r}"
    )
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))

    _settles(lam, fn, {"pinned-run"}, budget, Qualifier=version)
    _settles(lam, fn, {"floating-run"}, budget, Qualifier="$LATEST")
    _settles(lam, fn, {"pinned-run", "floating-run"}, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
