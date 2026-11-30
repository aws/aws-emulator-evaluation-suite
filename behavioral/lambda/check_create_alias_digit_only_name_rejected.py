"""create-alias-digit-only-name-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-digit-only-name-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"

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
        zf.writestr("app.py", _SOURCE)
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


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-alias-num-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, fn: str, role_arn: str) -> None:
    """Create the function, retrying only the refusal a not-yet-assumable new role causes."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip_bytes()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _alias_names(lam, fn: str) -> set[str]:
    names: set[str] = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn):
        names.update(a["Name"] for a in page["Aliases"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAlias refuses a name made only of digits, which would read as a version number,
    while the same digits followed by a letter are accepted and resolve to the version.
    """
    lam = ctx.client("lambda")
    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-alias-num-")
    _make_function(ctx, lam, fn, role_arn)
    version = lam.publish_version(FunctionName=fn)["Version"]

    legal = "2048a"
    made = lam.create_alias(FunctionName=fn, Name=legal, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=legal),
                             "ResourceNotFoundException"))
    assert made["Name"] == legal, f"CreateAlias echoed name {made['Name']!r}, sent {legal!r}"
    read = lam.get_alias(FunctionName=fn, Name=legal)
    assert read["FunctionVersion"] == version, (
        f"alias {legal!r} resolves to version {read['FunctionVersion']!r}, expected {version!r}"
    )

    digits = "2048"
    got = _refusal(lambda: lam.create_alias(FunctionName=fn, Name=digits, FunctionVersion=version))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{digits}' at 'name' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: (?!^[0-9]+$)([a-zA-Z0-9-_]+)",
    )
    assert got == expected, f"a digit-only alias name answered {got!r}, expected {expected!r}"

    names = _alias_names(lam, fn)
    assert names == {legal}, f"after the refusal the function lists aliases {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
