"""create-alias-description-over-256-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-description-over-256-chars-rejected"
GROUP = "alias-validation"
SERVICES = ["lambda"]

_SOURCE = """\
import os


def handler(event, context):
    return {"version": os.environ["AWS_LAMBDA_FUNCTION_VERSION"], "echo": event.get("n")}
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _on_gone(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_log_group(logs, group: str, budget_s: float = 60.0) -> None:
    """Remove ``group`` until three reads in a row find it missing; raise when it keeps returning."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group!r} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _refusal(call) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-ald-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_on_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-ald-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    # A role created moments ago may not be assumable yet; Lambda says so and the create is retried.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Role=role_arn,
                Runtime="python3.13",
                Handler="app.handler",
                Code={"ZipFile": _package()},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(
        _on_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An alias Description is held to 0..256 characters: 256 and empty are stored as given and
    the alias routes invokes to its version, while 257 is refused and leaves no alias behind.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, lam, _execution_role(ctx))
    version = lam.publish_version(FunctionName=fn)["Version"]

    at_limit = "d" * 256
    full = ctx.unique_name("full")
    lam.create_alias(FunctionName=fn, Name=full, FunctionVersion=version, Description=at_limit)
    ctx.on_cleanup(
        _on_gone(lambda: lam.delete_alias(FunctionName=fn, Name=full), "ResourceNotFoundException")
    )
    empty = ctx.unique_name("empty")
    lam.create_alias(FunctionName=fn, Name=empty, FunctionVersion=version, Description="")
    ctx.on_cleanup(
        _on_gone(lambda: lam.delete_alias(FunctionName=fn, Name=empty), "ResourceNotFoundException")
    )

    stored = lam.get_alias(FunctionName=fn, Name=full)
    assert stored["Description"] == at_limit, (
        f"a 256-character description read back as {len(stored['Description'])} characters"
    )
    assert stored["FunctionVersion"] == version, (
        f"alias points at {stored['FunctionVersion']!r}, expected version {version!r}"
    )
    blank = lam.get_alias(FunctionName=fn, Name=empty)
    assert blank["Description"] == "", f"an empty description read back as {blank['Description']!r}"

    out = lam.invoke(FunctionName=fn, Qualifier=full, Payload=json.dumps({"n": 7}).encode())
    body = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None, f"invoke through the alias errored: {body!r}"
    assert body == {"version": version, "echo": 7}, (
        f"invoke through the alias returned {body!r}, expected version {version!r} and echo 7"
    )

    over = ctx.unique_name("over")
    too_long = "d" * 257
    code, message = _refusal(
        lambda: lam.create_alias(
            FunctionName=fn, Name=over, FunctionVersion=version, Description=too_long
        )
    )
    ctx.on_cleanup(
        _on_gone(lambda: lam.delete_alias(FunctionName=fn, Name=over), "ResourceNotFoundException")
    )
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'description' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    ), f"a 257-character description was refused with {code!r}: {message!r}"

    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    missing = _refusal(lambda: lam.get_alias(FunctionName=fn, Name=over))
    assert missing == ("ResourceNotFoundException", f"Cannot find alias arn: {fn_arn}:{over}"), (
        f"looking up the refused alias answered {missing!r}, expected it not to exist"
    )
    names = {
        a["Name"]
        for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn)
        for a in page["Aliases"]
    }
    assert names == {full, empty}, f"the function lists aliases {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
