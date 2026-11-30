"""function-url-cors-origin-past-253-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-origin-past-253-chars-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_BODY = "def respond(event, context):\n    return {'statusCode': 200, 'body': 'up'}\n"


def _origin(length: int) -> str:
    """An https origin under example.com padded with a leading label to exactly ``length``."""
    span = length - len("https://") - len(".example.com")
    # DNS labels stay at 63 characters: every 64th character is a dot.
    host = "".join("." if i % 64 == 63 else "o" for i in range(span))
    out = f"https://{host}.example.com"
    assert len(out) == length, f"built an origin of {len(out)} characters, wanted {length}"
    return out


def _rejection(call):
    try:
        res = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the configuration was accepted, expected a refusal: {res!r}")


def _guarded(undo, *missing):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _setup(ctx, lam, fn: str) -> None:
    """Own role, then a zip-packaged function on it, each with its delete registered."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-urlcors-role-")
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=policy,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("web.py", _BODY)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="web.respond",
                Code={"ZipFile": blob.getvalue()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "role" not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda kept refusing the new execution role")
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunctionUrlConfig refuses a CORS origin of 254 characters and creates no URL,
    while an origin of exactly 253 characters is accepted and read back unchanged."""
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-urlcors-")
    _setup(ctx, lam, fn)
    too_long, at_limit = _origin(254), _origin(253)

    code, message = _rejection(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": [too_long]},
    ))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '[{too_long}]' at 'cors.allowOrigins' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less "
        "than or equal to 253, Member must have length greater than or equal to 1, Member "
        "must satisfy regular expression pattern: .*, Member must not be null]",
    ), f"a 254-character origin was answered with {code!r}: {message!r}"

    code, message = _rejection(lambda: lam.get_function_url_config(FunctionName=fn))
    assert (code, message) == (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    ), f"after the refusal the URL config read gave {code!r}: {message!r}"

    lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": [at_limit]},
    )
    ctx.on_cleanup(_guarded(lambda: lam.delete_function_url_config(FunctionName=fn),
                            "ResourceNotFoundException"))
    stored = lam.get_function_url_config(FunctionName=fn)
    assert stored["AuthType"] == "AWS_IAM", f"stored AuthType is {stored['AuthType']!r}"
    assert stored["Cors"]["AllowOrigins"] == [at_limit], (
        f"the 253-character origin was stored as {stored['Cors']['AllowOrigins']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
