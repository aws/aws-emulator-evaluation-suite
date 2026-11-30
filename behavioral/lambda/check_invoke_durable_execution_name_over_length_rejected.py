"""invoke-durable-execution-name-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-durable-execution-name-over-length-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def triple(step_context, n):
    return n * 3


@durable_execution
def entry(event, context: DurableContext):
    return {"tripled": context.step(triple(int(event["n"])))}
'''
_DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=150.0):
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("durable_entry.py", _SOURCE)
    return buf.getvalue()


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durname-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_DURABLE_POLICY), "NoSuchEntity"
    ))
    return arn


def _durable_function(ctx, lam, role_arn) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-durname-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A role created moments ago is not yet assumable by Lambda: bounded retry with backoff.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="durable_entry.entry",
                Code={"ZipFile": _package()},
                Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return name, lam.publish_version(FunctionName=name)["Version"]


def _execution_names(lam, fn, version) -> list[str]:
    names, marker = [], None
    for _ in range(20):
        kwargs = {"FunctionName": fn, "Qualifier": version}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        names.extend(e["DurableExecutionName"] for e in page["DurableExecutions"])
        marker = page.get("NextMarker")
        if not marker:
            return names
    raise AssertionError("ListDurableExecutionsByFunction kept returning a NextMarker")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Invoke runs a durable execution named with exactly 64 characters, and refuses a 65-character
    DurableExecutionName with a ValidationException before any execution is started."""
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))

    fn, version = _durable_function(ctx, lam, _exec_role(ctx))
    stem = ctx.unique_name("run-")
    at_limit = (stem + "x" * 64)[:64]
    past_limit = at_limit + "y"

    # Positive control: the longest legal name starts an execution that runs the handler.
    started = lam.invoke(
        FunctionName=fn, Qualifier=version, DurableExecutionName=at_limit,
        Payload=json.dumps({"n": 14}).encode(),
    )
    arn = started.get("DurableExecutionArn")
    assert arn, f"Invoke of a durable function carried no DurableExecutionArn: {sorted(started)!r}"

    deadline = time.monotonic() + 120
    while True:
        execution = lam.get_durable_execution(DurableExecutionArn=arn)
        if execution["Status"] in _TERMINAL:
            break
        assert time.monotonic() < deadline, f"execution still {execution['Status']!r} after 120 s"
        time.sleep(3)
    assert execution["Status"] == "SUCCEEDED", (
        f"the execution ended {execution['Status']!r}: {execution.get('Error')!r}"
    )
    assert execution["DurableExecutionName"] == at_limit, (
        f"the execution is named {execution['DurableExecutionName']!r}, not the 64-character name"
    )
    assert json.loads(execution["Result"]) == {"tripled": 42}, (
        f"the handler's step produced {execution.get('Result')!r}, expected tripled=42"
    )

    refused = _refusal(lambda: raw.invoke(
        FunctionName=fn, Qualifier=version, DurableExecutionName=past_limit,
        Payload=json.dumps({"n": 5}).encode(),
    ))
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at 'durableExecutionName' failed to "
        "satisfy constraint: Member must have length less than or equal to 64",
    ), f"a 65-character DurableExecutionName was answered {refused!r}"

    # The refusal started nothing: the version lists the 64-character run and no 65-character one.
    deadline = time.monotonic() + 60
    while True:
        names = _execution_names(lam, fn, version)
        if at_limit in names:
            break
        assert time.monotonic() < deadline, f"the started execution never listed; saw {names!r}"
        time.sleep(3)
    assert past_limit not in names, f"the refused name was listed as an execution: {names!r}"
    assert names == [at_limit], f"the version lists executions {names!r}, expected only one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
