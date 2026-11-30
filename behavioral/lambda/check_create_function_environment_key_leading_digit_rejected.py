"""create-function-environment-key-leading-digit-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-environment-key-leading-digit-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = """
import json
import os


def handler(event, context):
    return {"value": os.environ.get(event["name"])}
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_KEY_PATTERN = "[a-zA-Z]([a-zA-Z0-9_])+"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-envkey-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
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
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _function_names(lam) -> set[str]:
    names: set[str] = set()
    for page in lam.get_paginator("list_functions").paginate():
        names.update(f["FunctionName"] for f in page["Functions"])
    return names


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses an environment variable name starting with a digit and creates
    nothing, while the same name with the digit moved to the end is accepted and readable in code.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _own_role(ctx)
    good = ctx.unique_name("sim2real-envkey-ok-")
    bad = ctx.unique_name("sim2real-envkey-bad-")
    common = dict(Runtime="python3.13", Role=role, Handler="app.handler",
                  Code={"ZipFile": _package()}, Timeout=10,
                  Tags={"sim2real": CHECK})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good}"))
    _create_with_role_retry(lam, FunctionName=good,
                            Environment={"Variables": {"LIVES9": "nine"}}, **common)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=good),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=good,
        WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    # Registered first so a target that wrongly accepts the create does not leak the function.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=bad),
                             "ResourceNotFoundException"))
    code, message = _refusal(lambda: lam.create_function(
        FunctionName=bad, Environment={"Variables": {"9LIVES": "nine"}}, **common))
    expected = ("1 validation error detected: Value at 'environment.variables' failed to "
                "satisfy constraint: Map keys must satisfy constraint: [Member must satisfy "
                f"regular expression pattern: {_KEY_PATTERN}]")
    assert (code, message) == ("ValidationException", expected), (
        f"a leading-digit variable name gave {(code, message)!r}, "
        f"expected {('ValidationException', expected)!r}")

    names = _function_names(lam)
    assert bad not in names, "the refused CreateFunction still left a function in ListFunctions"
    assert good in names, "the accepted function is missing from ListFunctions"

    env = lam.get_function_configuration(FunctionName=good)["Environment"]["Variables"]
    assert env == {"LIVES9": "nine"}, f"the accepted function stored variables {sorted(env)!r}"
    out = lam.invoke(FunctionName=good, Payload=json.dumps({"name": "LIVES9"}).encode())
    assert "FunctionError" not in out, f"the accepted function errored: {out['Payload'].read()!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"value": "nine"}, f"the function read LIVES9 as {body!r}, expected 'nine'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
