"""function-url-cors-allow-header-over-1024-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-allow-header-over-1024-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
# Two header names that differ only in length: exactly at the 1024-character bound and one past it.
_AT_LIMIT = "x-" + "h" * 1022
_PAST_LIMIT = "x-" + "h" * 1023


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _url_configs(lam, fn: str) -> list:
    found = []
    for page in lam.get_paginator("list_function_url_configs").paginate(FunctionName=fn):
        found.extend(page["FunctionUrlConfigs"])
    return found


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return {'statusCode': 204}\n")
    return buf.getvalue()


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 7):
                time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes no condition
                continue
            raise
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunctionUrlConfig refuses a Cors.AllowHeaders entry of 1025 characters and creates no
    URL, while the same call with a 1024-character header creates one that reads it back intact.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-urlcors-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-urlcors-")
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=5, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    cors = {"AllowOrigins": ["https://www.example.com"], "AllowMethods": ["GET"]}
    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={**cors, "AllowHeaders": [_PAST_LIMIT]}))
    assert got == ("ValidationException", (
        f"1 validation error detected: Value '[{_PAST_LIMIT}]' at 'cors.allowHeaders' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less than "
        "or equal to 1024, Member must have length greater than or equal to 0, Member must "
        "satisfy regular expression pattern: .*, Member must not be null]"
    )), f"a 1025-character header was answered {got[0]!r}: {got[1][-240:]!r}"
    assert _url_configs(lam, fn) == [], "the refused call still left a function URL"

    lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={**cors, "AllowHeaders": [_AT_LIMIT]})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))

    read = lam.get_function_url_config(FunctionName=fn)
    headers = read["Cors"].get("AllowHeaders")
    assert headers == [_AT_LIMIT], (
        f"the URL's AllowHeaders reads back as {[len(h) for h in headers or []]!r} character(s), "
        "expected one 1024-character header"
    )
    assert read["AuthType"] == "AWS_IAM", f"the URL's AuthType is {read['AuthType']!r}"
    listed = _url_configs(lam, fn)
    assert len(listed) == 1, f"ListFunctionUrlConfigs shows {len(listed)} URL(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
