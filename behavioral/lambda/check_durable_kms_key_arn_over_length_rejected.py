"""durable-kms-key-arn-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'durable-kms-key-arn-over-length-rejected'
GROUP = 'durable-config'
SERVICES = ['lambda']

_MAX_ARN = 10000
_CODE = "def handler(event, context):\n    return event\n"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("main.py", _CODE)
    return out.getvalue()


def _gone_ok(delete, *missing: str):
    """Teardown that raises unless ``delete()`` succeeds or reports one of ``missing``."""

    def teardown() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return teardown


def _expect_error(call) -> tuple[str, str]:
    """(Error.Code, Error.Message) of ``call``; raises when the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _new_function(lam, name: str, role: str, durable: dict) -> dict:
    """CreateFunction with a bounded wait for the new role to become assumable."""
    delay = 1
    for _ in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="main.handler",
                Code={"ZipFile": _package()}, DurableConfig=durable,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assumed" not in msg:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16)
    raise AssertionError("Lambda could not assume the new execution role in time")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DurableConfig.KMSKeyArn may be empty (no customer key) but at most 10000 characters:
    an empty value creates a durable function with no key, one over the bound creates nothing.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-durkms-")
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    keyless = ctx.unique_name("sim2real-durkms-")
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=keyless),
                            "ResourceNotFoundException"))
    made = _new_function(lam, keyless, role, {"ExecutionTimeout": 600, "KMSKeyArn": ""})
    assert made["DurableConfig"]["ExecutionTimeout"] == 600, (
        f"CreateFunction echoed DurableConfig {made.get('DurableConfig')!r}"
    )
    stored = lam.get_function_configuration(FunctionName=keyless).get("DurableConfig") or {}
    assert stored.get("ExecutionTimeout") == 600 and "KMSKeyArn" not in stored, (
        f"an empty KMSKeyArn should leave the durable function keyless, read back {stored!r}"
    )

    oversized = "arn:aws:kms:" + "k" * (_MAX_ARN + 1 - len("arn:aws:kms:"))
    assert len(oversized) == _MAX_ARN + 1
    refused = ctx.unique_name("sim2real-durkms-")
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=refused),
                            "ResourceNotFoundException"))
    got = _expect_error(lambda: lam.create_function(
        FunctionName=refused, Runtime="python3.13", Role=role, Handler="main.handler",
        Code={"ZipFile": _package()},
        DurableConfig={"ExecutionTimeout": 600, "KMSKeyArn": oversized},
        Tags={"sim2real": CHECK},
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{oversized}' at 'durableConfig.kMSKeyArn' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_MAX_ARN}",
    )
    assert got == want, (
        f"an over-length KMSKeyArn: expected {want[0]!r} with the length message, "
        f"got {got[0]!r} / {got[1][:160]!r}... ({len(got[1])} chars)"
    )
    missing = _expect_error(lambda: lam.get_function(FunctionName=refused))
    assert missing == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused}",
    ), f"the refused durable function exists after all: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
