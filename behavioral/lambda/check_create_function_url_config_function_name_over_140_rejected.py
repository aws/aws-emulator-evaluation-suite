"""create-function-url-config-function-name-over-140-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-url-config-function-name-over-140-rejected"
GROUP = "function-urls"
SERVICES = ["lambda"]

_LIMIT = 140

_SOURCE = "exports.handler = async () => ({ statusCode: 200, body: 'up' });\n"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _SOURCE)
    return buf.getvalue()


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-furl-len-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _new_function(ctx, lam, fn: str, role_arn: str) -> str:
    """Create the function and return its ARN; only a not-yet-assumable role is retried."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_bytes()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _alias(ctx, lam, fn: str, name: str, version: str) -> None:
    lam.create_alias(FunctionName=fn, Name=name, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=name),
                             "ResourceNotFoundException"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunctionUrlConfig takes a qualified function ARN of exactly 140 characters and refuses
    one of 141 naming an equally real alias, so the bound is on the identifier's length alone.
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-furl-len-")
    fn_arn = _new_function(ctx, lam, fn, role_arn)
    version = lam.publish_version(FunctionName=fn)["Version"]

    fit = _LIMIT - len(fn_arn) - 1
    assert 1 <= fit < 128, f"function ARN of {len(fn_arn)} characters leaves {fit} for an alias"
    at_limit, over_limit = "q" * fit, "q" * (fit + 1)
    _alias(ctx, lam, fn, at_limit, version)
    _alias(ctx, lam, fn, over_limit, version)

    ok_id = f"{fn_arn}:{at_limit}"
    long_id = f"{fn_arn}:{over_limit}"
    assert (len(ok_id), len(long_id)) == (_LIMIT, _LIMIT + 1), (len(ok_id), len(long_id))

    made = lam.create_function_url_config(FunctionName=ok_id, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function_url_config(FunctionName=fn, Qualifier=at_limit),
        "ResourceNotFoundException"))
    assert made["FunctionArn"] == ok_id, (
        f"URL config names function {made['FunctionArn']!r}, expected the {_LIMIT}-character ARN"
    )
    assert made["AuthType"] == "AWS_IAM", f"AuthType came back {made['AuthType']!r}"
    read = lam.get_function_url_config(FunctionName=fn, Qualifier=at_limit)
    assert read["FunctionUrl"] == made["FunctionUrl"], (
        f"the alias reads back URL {read['FunctionUrl']!r}, created {made['FunctionUrl']!r}"
    )

    got = _refusal(lambda: lam.create_function_url_config(FunctionName=long_id, AuthType="AWS_IAM"))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{long_id}' at 'functionName' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert got == expected, f"a {_LIMIT + 1}-character function name answered {got!r}"

    absent = _refusal(lambda: lam.get_function_url_config(FunctionName=fn, Qualifier=over_limit))
    assert absent == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the alias behind the refused call reads back {absent!r}, expected no URL config"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
