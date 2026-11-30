"""function-url-cors-method-longer-than-six-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-method-longer-than-six-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_SOURCE = """
def handler(event, context):
    return {"statusCode": 200, "body": "ok"}
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ORIGIN = "https://www.example.com"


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


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-urlcors-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunctionUrlConfig refuses a Cors.AllowMethods entry longer than six characters
    (OPTIONS) and stores no URL; the six-character DELETE beside GET is stored as sent.
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-urlcors-")
    created = _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=_own_role(ctx), Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    _until_active(lam, fn)

    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [_ORIGIN], "AllowMethods": ["GET", "OPTIONS"]},
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[GET, OPTIONS]' at 'cors.allowMethods' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less than "
        "or equal to 6, Member must have length greater than or equal to 0, Member must satisfy "
        "regular expression pattern: .*, Member must not be null]",
    )
    assert got == want, f"AllowMethods with OPTIONS was answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    want_absent = (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    )
    assert absent == want_absent, (
        f"after the refused create, GetFunctionUrlConfig answered {absent!r}, expected {want_absent!r}"
    )

    methods = ["DELETE", "GET"]
    url = lam.create_function_url_config(
        FunctionName=fn, AuthType="AWS_IAM",
        Cors={"AllowOrigins": [_ORIGIN], "AllowMethods": methods},
    )
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function_url_config(FunctionName=fn),
                            "ResourceNotFoundException"))
    assert url["FunctionArn"] == created["FunctionArn"], (
        "CreateFunctionUrlConfig names a different function ARN than CreateFunction returned"
    )

    read = lam.get_function_url_config(FunctionName=fn)
    assert read["AuthType"] == "AWS_IAM", f"stored AuthType {read['AuthType']!r}"
    assert read["FunctionUrl"] == url["FunctionUrl"], "the stored URL differs from the created one"
    assert sorted(read["Cors"]["AllowMethods"]) == sorted(methods), (
        f"stored AllowMethods {read['Cors'].get('AllowMethods')!r}, sent {methods!r}"
    )
    assert read["Cors"]["AllowOrigins"] == [_ORIGIN], (
        f"stored AllowOrigins {read['Cors'].get('AllowOrigins')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
