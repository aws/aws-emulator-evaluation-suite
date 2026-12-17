"""delete-function-name-past-64-chars-refused-as-not-found."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-name-past-64-chars-refused-as-not-found"
GROUP = "validation"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _sized(prefix: str, size: int) -> str:
    """``prefix`` right-padded with digits to exactly ``size`` characters."""
    assert len(prefix) <= size, f"prefix {prefix!r} is longer than {size}"
    return prefix + "7" * (size - len(prefix))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFunction answers a 65-character bare name with not-found rather than a length refusal;
    the 64-character function beside it survives and is deleted by its longer full ARN.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteFunction.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-delname-")
    fn = _sized(base, 64)
    over = _sized(base, 65)
    role_name = ctx.unique_name("sim2real-delname-role-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    delay = 2.0
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagates it to Lambda.
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    assert created["FunctionName"] == fn and len(fn) == 64, (
        f"created {len(created['FunctionName'])}-character name, expected the 64-character one"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    got = _refusal(lambda: lam.delete_function(FunctionName=over))
    over_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{over}"
    assert got == ("ResourceNotFoundException", f"Function not found: {over_arn}"), (
        f"deleting by a 65-character name gave {got!r}"
    )

    live = lam.get_function(FunctionName=fn)["Configuration"]
    assert live["FunctionArn"] == fn_arn, (
        f"after the refused delete the 64-character function read back as {live['FunctionArn']!r}"
    )

    gone = lam.delete_function(FunctionName=fn_arn)
    assert gone["StatusCode"] == 204, (
        f"deleting by the {len(fn_arn)}-character ARN answered {gone['StatusCode']!r}"
    )
    got = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"reading the function after its ARN delete gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
