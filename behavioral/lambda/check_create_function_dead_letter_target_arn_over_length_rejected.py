"""create-function-dead-letter-target-arn-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-dead-letter-target-arn-over-length-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_MAX_ARN = 10000
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _package(source: str) -> bytes:
    """A zip archive holding ``source`` as ``main.py``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        entry = zipfile.ZipInfo("main.py", date_time=(2021, 6, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        archive.writestr(entry, source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_function(lam, name: str):
    """Delete function ``name`` and wait until a read no longer finds it."""

    def undo() -> None:
        try:
            lam.delete_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 30
        while True:
            try:
                lam.get_function(FunctionName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"function {name} still readable 30 s after its delete")
            time.sleep(3)

    return undo


def _create_with_fresh_role(lam, **kwargs):
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    pause = 2.0
    for _ in range(9):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "cannot be assumed" in err["Message"]:
                time.sleep(pause)
                pause = min(pause * 2, 16.0)
                continue
            raise
    raise AssertionError("the new execution role never became assumable by Lambda")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses an empty DeadLetterConfig.TargetArn and one of 10001 characters,
    one past the model's length bound, creating no function; the same request without it succeeds.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-dlqlen-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    accepted_fn = ctx.unique_name("sim2real-dlqlen-ok-")
    refused_fn = ctx.unique_name("sim2real-dlqlen-long-")
    common = {
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "main.handler",
        "Code": {"ZipFile": _package(_SOURCE)},
        "Tags": {"sim2real": CHECK},
    }

    ctx.on_cleanup(_remove_function(lam, accepted_fn))
    _create_with_fresh_role(lam, FunctionName=accepted_fn, **common)
    stored = lam.get_function_configuration(FunctionName=accepted_fn)
    assert stored["FunctionName"] == accepted_fn, f"read back {stored['FunctionName']!r}"
    assert "DeadLetterConfig" not in stored, (
        f"a function created without a dead-letter target reports {stored['DeadLetterConfig']!r}"
    )

    ctx.on_cleanup(_remove_function(lam, refused_fn))
    empty = _refusal(lambda: lam.create_function(
        FunctionName=refused_fn, DeadLetterConfig={"TargetArn": ""}, **common
    ))
    assert empty == (
        "InvalidParameterValueException",
        "Invalid dead letter queue ARN: ARNs must start with 'arn:': ",
    ), f"an empty TargetArn was refused with {empty!r}"

    prefix = f"arn:aws:sqs:{ctx.region}:{ctx.account}:"
    too_long = prefix + "q" * (_MAX_ARN + 1 - len(prefix))
    assert len(too_long) == _MAX_ARN + 1, len(too_long)

    got = _refusal(lambda: lam.create_function(
        FunctionName=refused_fn, DeadLetterConfig={"TargetArn": too_long}, **common
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'deadLetterConfig.targetArn' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_MAX_ARN}",
    ), f"a {len(too_long)}-character TargetArn was refused with {got[0]!r}: {got[1][-200:]!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=refused_fn))
    assert missing[0] == "ResourceNotFoundException", (
        f"the refused create left a readable function: {missing!r}"
    )
    assert missing[1] == (
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused_fn}"
    ), missing[1]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
