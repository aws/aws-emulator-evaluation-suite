"""function-url-config-duplicate-create-rejected-auth-switch-advances-last-modified."""

from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-config-duplicate-create-rejected-auth-switch-advances-last-modified"
GROUP = "function_url"
SERVICES = ["iam", "lambda", "logs"]

_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."

_CORS_FIRST = {"AllowOrigins": ["https://api.example.com"], "AllowMethods": ["GET"], "MaxAge": 0}
_CORS_DUPLICATE_ATTEMPT = {
    "AllowOrigins": ["https://app.example.com"], "AllowMethods": ["POST"], "MaxAge": 3600,
}


def _teardown(undo, *not_found: str):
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


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _create_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-fucrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC),
                             "NoSuchEntity"))
    return role["Arn"]


def _create_function(lam, **kwargs):
    """CreateFunction, retried while the role this check just created propagates in IAM."""
    deadline = time.monotonic() + 90.0
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            not_ready = (err.get("Code") == "InvalidParameterValueException"
                         and err.get("Message") == _ROLE_NOT_READY)
            if not not_ready or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _wait_active(lam, fn, timeout_s=90.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last["State"] == "Failed":
            raise AssertionError(f"function {fn} entered Failed: {last.get('StateReason')}")
        if last["State"] == "Active":
            return
        time.sleep(1.5)
    raise AssertionError(f"{fn} did not become Active within {timeout_s}s; last={last!r}")


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` raises exactly ``(code, message)``; raises on an unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message"))
        assert got == (code, message), f"expected ({code!r}, {message!r}), got {got!r}"
        return
    raise AssertionError(f"expected ({code!r}, {message!r}) but the call succeeded: {result!r}")


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A duplicate CreateFunctionUrlConfig leaves AuthType, Cors and CreationTime unchanged.
    An AuthType switch through UpdateFunctionUrlConfig advances LastModifiedTime past
    CreationTime, and a never-created function name is refused by its own absence.
    """
    lam = ctx.client("lambda")
    role_arn = _create_role(ctx)
    fn = ctx.unique_name("sim2real-behav-fuc-")

    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    _create_function(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Handler="index.handler",
        Role=role_arn,
        Code={"ZipFile": _zip("def handler(e, c):\n    return {'ok': True}\n")},
        MemorySize=128,
        Timeout=10,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)

    lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM", Cors=_CORS_FIRST)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    first = lam.get_function_url_config(FunctionName=fn)
    assert first["AuthType"] == "AWS_IAM", f"expected AuthType AWS_IAM, got {first['AuthType']!r}"

    fn_arn = first["FunctionArn"]
    _DUPLICATE = (
        "ResourceConflictException",
        f"Failed to create function url config for [functionArn = {fn_arn}]. "
        f"Error message:  FunctionUrlConfig exists for this Lambda function",
    )
    expect_error(
        lambda: lam.create_function_url_config(
            FunctionName=fn, AuthType="AWS_IAM", Cors=_CORS_DUPLICATE_ATTEMPT
        ),
        *_DUPLICATE,
    )

    after_duplicate = lam.get_function_url_config(FunctionName=fn)
    assert after_duplicate["AuthType"] == first["AuthType"], (
        f"a refused duplicate create must leave AuthType at {first['AuthType']!r}, "
        f"got {after_duplicate['AuthType']!r}"
    )
    assert after_duplicate["Cors"] == first["Cors"], (
        f"a refused duplicate create must leave Cors at {first['Cors']!r}, "
        f"got {after_duplicate['Cors']!r}"
    )
    assert after_duplicate["CreationTime"] == first["CreationTime"], (
        f"a refused duplicate create must leave CreationTime at {first['CreationTime']!r}, "
        f"got {after_duplicate['CreationTime']!r}"
    )

    lam.update_function_url_config(FunctionName=fn, AuthType="NONE")
    switched = lam.get_function_url_config(FunctionName=fn)
    assert switched["AuthType"] == "NONE", (
        f"UpdateFunctionUrlConfig(AuthType=NONE) should switch AuthType to NONE, "
        f"got {switched['AuthType']!r}"
    )
    assert _parse_time(switched["LastModifiedTime"]) > _parse_time(switched["CreationTime"]), (
        f"an AuthType switch must advance LastModifiedTime past CreationTime, "
        f"got LastModifiedTime={switched['LastModifiedTime']!r} "
        f"CreationTime={switched['CreationTime']!r}"
    )

    never_created = ctx.unique_name("sim2real-behav-fuc-never-")
    _NAME_NOT_FOUND = ("ResourceNotFoundException", "Function does not exist")
    expect_error(
        lambda: lam.create_function_url_config(FunctionName=never_created, AuthType="AWS_IAM"),
        *_NAME_NOT_FOUND,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
