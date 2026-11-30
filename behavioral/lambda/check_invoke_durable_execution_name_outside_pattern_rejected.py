"""invoke-durable-execution-name-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-durable-execution-name-outside-pattern-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def doubled(step_context, n):
    return n * 2


@durable_execution
def handler(event, context: DurableContext):
    return {"twice": context.step(doubled(event["n"]))}
"""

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
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise when the budget ends."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dxname-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_gone_ok(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, waiting out a just-created role that Lambda cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation exposes no condition to poll
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _until_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, not Active"
        assert time.monotonic() < deadline, "function still Pending after 120s"
        time.sleep(2)


def _executions(lam, fn: str) -> list[dict]:
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": fn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page["DurableExecutions"])
        marker = page.get("NextMarker")
        if not marker:
            return found


def _terminal(lam, arn: str) -> dict:
    """GetDurableExecution once the execution is visible and finished."""
    deadline = time.monotonic() + 180
    while True:
        try:
            state = lam.get_durable_execution(DurableExecutionArn=arn)
            if state["Status"] in _TERMINAL:
                return state
        except ClientError as exc:
            # a just-started execution can be listed before it is readable
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        assert time.monotonic() < deadline, "durable execution not finished after 180s"
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoke refuses a DurableExecutionName outside ^[a-zA-Z0-9-_]+$ and starts no execution;
    a name using every allowed character class starts one that runs to its result under that name.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-dxname-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
    )
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    _until_active(lam, fn)

    suffix = ctx.unique_name("")
    bad = f"order.{suffix}"
    got = _refusal(lambda: lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"n": 4}).encode(), DurableExecutionName=bad,
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'durableExecutionName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+",
    )
    assert got == want, f"DurableExecutionName {bad!r} was answered {got!r}, expected {want!r}"

    good = f"Order-{suffix}_9"
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"n": 21}).encode(), DurableExecutionName=good,
    )
    assert started["StatusCode"] == 202, f"the durable invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    assert arn.endswith(f"/durable-execution/{good}/" + arn.rsplit("/", 1)[-1]), (
        "the execution ARN does not carry the requested execution name"
    )

    final = _terminal(lam, arn)
    assert final["Status"] == "SUCCEEDED", f"the durable execution ended {final['Status']!r}"
    assert final["DurableExecutionName"] == good, (
        f"the execution is named {final['DurableExecutionName']!r}, expected {good!r}"
    )
    assert json.loads(final["Result"]) == {"twice": 42}, f"execution result {final.get('Result')!r}"

    deadline = time.monotonic() + 60
    names = sorted(e["DurableExecutionName"] for e in _executions(lam, fn))
    while good not in names and time.monotonic() < deadline:
        time.sleep(3)  # the listing may trail GetDurableExecution
        names = sorted(e["DurableExecutionName"] for e in _executions(lam, fn))
    assert names == [good], f"the function lists executions {names!r}, expected only {good!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
