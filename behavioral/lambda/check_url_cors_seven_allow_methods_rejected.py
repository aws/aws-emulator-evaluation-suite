"""url-cors-seven-allow-methods-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "url-cors-seven-allow-methods-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'statusCode': 204}\n"
_SIX = ["GET", "PUT", "POST", "DELETE", "PATCH", "HEAD"]
_SEVEN = _SIX + ["*"]
_SEVEN_TEXT = "[GET, PUT, POST, DELETE, PATCH, HEAD, *]"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("web.py", _SOURCE)
    return buf.getvalue()


def _own_role(ctx, iam) -> str:
    """An execution role trusted by Lambda; its teardown is registered before it is returned."""
    name = ctx.unique_name("sim2real-corsm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="web.handler",
                Code={"ZipFile": _archive()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            assumable = "cannot be assumed" not in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or assumable:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off and retry the create.
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL's Cors.AllowMethods holds at most six entries: seven are refused on create
    and on update, leaving no URL and then the stored six-entry list untouched.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_arn = _own_role(ctx, iam)
    fn = ctx.unique_name("sim2real-corsm-fn-")
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # Registered before any create attempt, so a URL a target wrongly accepts is still removed.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))

    def cors(methods):
        return {"AllowOrigins": ["https://www.example.com"], "AllowMethods": methods}

    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM", Cors=cors(_SEVEN)))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{_SEVEN_TEXT}' at 'cors.allowMethods' "
                   "failed to satisfy constraint: Member must have length less than or equal to 6"), (
        f"CreateFunctionUrlConfig with seven AllowMethods was answered {got!r}"
    )
    got = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"after the refused create, GetFunctionUrlConfig answered {got!r}, expected no URL"
    )

    made = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM", Cors=cors(_SIX))
    assert made["AuthType"] == "AWS_IAM", f"created URL has AuthType {made['AuthType']!r}"

    got = _refusal(lambda: lam.update_function_url_config(FunctionName=fn, Cors=cors(_SEVEN)))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{_SEVEN_TEXT}' at 'cors.allowMethods' "
                   "failed to satisfy constraint: Member must have length less than or equal to 6"), (
        f"UpdateFunctionUrlConfig with seven AllowMethods was answered {got!r}"
    )

    stored = lam.get_function_url_config(FunctionName=fn)["Cors"]
    assert sorted(stored["AllowMethods"]) == sorted(_SIX), (
        f"stored AllowMethods are {stored['AllowMethods']!r}, expected the six accepted on create"
    )
    assert stored["AllowOrigins"] == ["https://www.example.com"], (
        f"stored AllowOrigins are {stored['AllowOrigins']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
