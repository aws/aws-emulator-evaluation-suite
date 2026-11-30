"""create-function-publish-to-outside-enum-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-publish-to-outside-enum-rejected"
GROUP = "publish-target"
SERVICES = ["lambda"]

_HANDLER_SOURCE = "def handler(event, context):\n    return {'published': True}\n"
_ASSUME_FAILS = "The role defined for the function cannot be assumed by Lambda."


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("app.py", _HANDLER_SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _own_role(ctx) -> str:
    """An execution role trusted by Lambda with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pto-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_once_role_is_usable(lam, request: dict) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_FAILS:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a PublishTo outside LATEST_PUBLISHED and creates nothing under that
    name, while the same request carrying LATEST_PUBLISHED creates a readable function.
    """
    lam = ctx.client("lambda")
    role_arn = _own_role(ctx)
    package = _package()

    def request(name: str, target: str) -> dict:
        return {
            "FunctionName": name,
            "Runtime": "python3.13",
            "Handler": "app.handler",
            "Role": role_arn,
            "Code": {"ZipFile": package},
            "PublishTo": target,
            "Tags": {"sim2real": CHECK},
        }

    kept = ctx.unique_name("sim2real-pto-ok-")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=kept), "ResourceNotFoundException")
    )
    made = _create_once_role_is_usable(lam, request(kept, "LATEST_PUBLISHED"))
    assert made["FunctionName"] == kept, f"control create named {made['FunctionName']!r}"
    assert made["Version"] == "$LATEST", f"control create reported version {made['Version']!r}"
    read = lam.get_function(FunctionName=kept)["Configuration"]
    assert read["FunctionArn"] == made["FunctionArn"], (
        f"GetFunction returned an ARN unlike the create's: {read['FunctionArn'] == made['FunctionArn']}"
    )

    refused = ctx.unique_name("sim2real-pto-bad-")
    # Registered before the call, so a wrongly accepted create is still removed.
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=refused), "ResourceNotFoundException")
    )
    got = _refusal(lambda: lam.create_function(**request(refused, "LATEST")))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'LATEST' at 'publishTo' failed to satisfy constraint: "
        "Member must satisfy enum value set: [LATEST_PUBLISHED]",
    )
    assert got == expected, f"PublishTo LATEST answered {got!r}, expected {expected!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=refused))
    want_missing = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused}",
    )
    assert missing == want_missing, f"the refused function read back as {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
