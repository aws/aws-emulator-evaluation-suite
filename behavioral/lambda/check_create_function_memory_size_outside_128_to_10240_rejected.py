"""create-function-memory-size-outside-128-to-10240-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-memory-size-outside-128-to-10240-rejected"
GROUP = "configuration-limits"
SERVICES = ["lambda"]

HANDLER_SOURCE = """\
import os


def handler(event, context):
    return {
        "context_mb": int(context.memory_limit_in_mb),
        "env_mb": os.environ.get("AWS_LAMBDA_FUNCTION_MEMORY_SIZE"),
    }
"""

ASSUME_BY_LAMBDA = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", HANDLER_SOURCE)
    return buf.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _create_when_role_ready(lam, **params):
    """CreateFunction, retried a bounded number of times while the new role propagates."""
    for attempt in range(10):
        try:
            return lam.create_function(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != ROLE_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _report(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {fn} failed: status {resp['StatusCode']!r}, body {body!r}"
    )
    return body


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses MemorySize 127, 10241 and 32768 and creates nothing, while 128 and
    10240 are accepted and are the memory the running handler is given.
    """
    lam = ctx.client("lambda")
    unchecked = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-memsz-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(ASSUME_BY_LAMBDA),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-memsz-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    params = dict(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
    )
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    # The role must be usable before a refusal can be blamed on MemorySize alone.
    _create_when_role_ready(lam, **params, MemorySize=128)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    floor = _report(lam, fn)
    assert floor == {"context_mb": 128, "env_mb": "128"}, (
        f"a function created with MemorySize=128 reported {floor!r} at runtime"
    )
    lam.delete_function(FunctionName=fn)
    code, msg = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert (code, msg) == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"reading the deleted function gave {(code, msg)!r}"
    )

    refused = {}
    for size in (127, 10241, 32768):
        refused[size] = _refusal(lambda s=size: unchecked.create_function(**params, MemorySize=s))
        gone = _refusal(lambda: lam.get_function(FunctionName=fn))
        assert gone == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
            f"after CreateFunction with MemorySize={size} was refused, GetFunction gave {gone!r}"
        )
    assert refused[127] == (
        "ValidationException",
        "1 validation error detected: Value '127' at 'memorySize' failed to satisfy constraint: "
        "Member must have value greater than or equal to 128",
    ), f"MemorySize=127 was refused with {refused[127]!r}"
    ceiling = ("ValidationException",
               "'MemorySize' value failed to satisfy constraint: Member must have value less "
               "than or equal to 10240")
    assert refused[10241] == ceiling, f"MemorySize=10241 was refused with {refused[10241]!r}"
    assert refused[32768] == ceiling, f"MemorySize=32768 was refused with {refused[32768]!r}"

    created = lam.create_function(**params, MemorySize=10240)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert created["MemorySize"] == 10240, f"CreateFunction echoed {created['MemorySize']!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    stored = lam.get_function_configuration(FunctionName=fn)["MemorySize"]
    assert stored == 10240, f"GetFunctionConfiguration reports MemorySize {stored!r}"
    top = _report(lam, fn)
    assert top == {"context_mb": 10240, "env_mb": "10240"}, (
        f"a function created with MemorySize=10240 reported {top!r} at runtime"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
