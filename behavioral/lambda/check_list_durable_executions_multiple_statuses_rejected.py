"""list-durable-executions-multiple-statuses-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-durable-executions-multiple-statuses-rejected'
GROUP = 'durable_execution'
SERVICES = ['lambda']

RUNTIME = "python3.13"
POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
)
ALL_STATUSES = ["RUNNING", "SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"]

HANDLER = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def tally(step_context, items):
    return sum(items)


@durable_execution
def handler(event, context: DurableContext):
    return {"total": context.step(tally(event["items"]))}
"""


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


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


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 3.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-dxrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _listed(lam, fn: str, version: str, execution: str, statuses: list) -> list:
    """ARNs of the named execution that the function version's listing returns for ``statuses``."""
    arns, marker = [], None
    while True:
        # Statuses cannot be combined with a DurableExecutionName filter; the function scopes it.
        kwargs = dict(FunctionName=fn, Qualifier=version, Statuses=statuses)
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        arns += [e["DurableExecutionArn"] for e in page.get("DurableExecutions", [])
                 if e.get("DurableExecutionName") == execution]
        marker = page.get("NextMarker")
        if not marker:
            return arns


def _poll(read, done, *, what: str, attempts: int = 25, delay_s: float = 2.0):
    for _ in range(attempts):
        value = read()
        if done(value):
            return value
        time.sleep(delay_s)
    raise AssertionError(f"gave up waiting for {what}; last read {value!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ListDurableExecutionsByFunction filters executions by a single status and refuses a
    Statuses list of more than one entry, leaving the completed execution listable by its status.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx, iam)

    fn = ctx.unique_name("sim2real-behav-dxfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip({"app.py": HANDLER})}, Timeout=30, MemorySize=128,
        DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, Qualifier=version,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    execution = ctx.unique_name("sim2real-behav-dx-")
    lam.invoke(FunctionName=fn, Qualifier=version, InvocationType="Event",
               DurableExecutionName=execution, Payload=json.dumps({"items": [4, 9, 16]}).encode())
    arns = _poll(lambda: _listed(lam, fn, version, execution, ["SUCCEEDED"]), lambda a: len(a) == 1,
                 what=f"execution {execution} to be listed as SUCCEEDED")
    detail = lam.get_durable_execution(DurableExecutionArn=arns[0])
    assert detail["Status"] == "SUCCEEDED", f"the execution ended {detail['Status']!r}"
    assert json.loads(detail["Result"]) == {"total": 29}, (
        f"the execution's result was {detail.get('Result')!r}, expected the step's sum 29"
    )

    others = [s for s in ALL_STATUSES if s != "SUCCEEDED"]
    for status in others:
        assert _listed(lam, fn, version, execution, [status]) == [], (
            f"a {status} filter listed the execution that succeeded"
        )

    got = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=fn, Qualifier=version, Statuses=["SUCCEEDED", "FAILED"]))
    expected = ("InvalidParameterValueException", "Cannot filter by more than one status")
    assert got == expected, f"two Statuses entries were answered {got!r}, expected {expected!r}"

    eleven = ALL_STATUSES * 2 + ["SUCCEEDED"]
    got = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=fn, Qualifier=version, Statuses=eleven))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(eleven)}]' at 'statuses' failed to "
        "satisfy constraint: Member must have length less than or equal to 10",
    )
    assert got == expected, f"eleven Statuses entries were answered {got!r}, expected {expected!r}"

    assert _listed(lam, fn, version, execution, ["SUCCEEDED"]) == arns, (
        "after the refused listings the succeeded execution was no longer listed by status"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
