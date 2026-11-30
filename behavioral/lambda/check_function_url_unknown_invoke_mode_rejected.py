"""function-url-unknown-invoke-mode-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-unknown-invoke-mode-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, iam, name: str) -> None:
    """A python function behind a fresh execution role; role deleted after the function."""
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    code = _package()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": code}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL with an InvokeMode outside BUFFERED and RESPONSE_STREAM is refused and no URL
    is created, while RESPONSE_STREAM on the same function is accepted and read back.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-urlmode-")
    _make_function(ctx, lam, iam, name)

    bad_mode = "STREAMING"
    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=name, AuthType="AWS_IAM", InvokeMode=bad_mode))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{bad_mode}' at 'invokeMode' failed to satisfy "
        "constraint: Member must satisfy enum value set: [RESPONSE_STREAM, BUFFERED]",
    ), f"an unknown InvokeMode was answered {got!r}"

    absent = _refusal(lambda: lam.get_function_url_config(FunctionName=name))
    assert absent == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"after the refused create, reading the URL config gave {absent!r}, expected not found"
    )

    made = lam.create_function_url_config(
        FunctionName=name, AuthType="AWS_IAM", InvokeMode="RESPONSE_STREAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=name),
                             "ResourceNotFoundException"))
    assert made["InvokeMode"] == "RESPONSE_STREAM", f"create echoed {made.get('InvokeMode')!r}"

    read = lam.get_function_url_config(FunctionName=name)
    assert read["InvokeMode"] == "RESPONSE_STREAM", (
        f"the stored InvokeMode is {read.get('InvokeMode')!r}, expected 'RESPONSE_STREAM'"
    )
    assert read["AuthType"] == "AWS_IAM", f"the stored AuthType is {read.get('AuthType')!r}"
    assert read["FunctionUrl"] == made["FunctionUrl"], (
        "the URL read back differs from the URL the create returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
