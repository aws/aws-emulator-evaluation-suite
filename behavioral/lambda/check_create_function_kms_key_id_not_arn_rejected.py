"""create-function-kms-key-id-not-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-kms-key-id-not-arn-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_SOURCE = (
    "import os\n\n"
    "def handler(event, context):\n"
    "    return {'motto': os.environ['MOTTO']}\n"
)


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 3.0,
                    budget_s: float = 40.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a KMSKeyArn given as a bare key id, outside the ARN pattern, creating
    no function; the same key by its ARN encrypts an environment the running code still reads.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-envkey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))

    role_name = ctx.unique_name("sim2real-envkey-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    motto = "sealed-with-own-key"
    common = {
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "main.handler",
        "Code": {"ZipFile": _package(_SOURCE)},
        "Environment": {"Variables": {"MOTTO": motto}},
        "Tags": {"sim2real": CHECK},
    }

    accepted_fn = ctx.unique_name("sim2real-envkey-ok-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{accepted_fn}"))
    ctx.on_cleanup(_remove_function(lam, accepted_fn))
    _create_with_fresh_role(lam, FunctionName=accepted_fn, KMSKeyArn=key["Arn"], **common)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=accepted_fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stored = lam.get_function_configuration(FunctionName=accepted_fn)
    assert stored.get("KMSKeyArn") == key["Arn"], (
        f"the function reports KMSKeyArn {stored.get('KMSKeyArn')!r}, not the key it was given"
    )
    resp = lam.invoke(FunctionName=accepted_fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp and body == {"motto": motto}, (
        f"the function read its encrypted environment as {body!r} ({resp.get('FunctionError')!r})"
    )

    refused_fn = ctx.unique_name("sim2real-envkey-id-")
    ctx.on_cleanup(_remove_function(lam, refused_fn))
    got = _refusal(lambda: lam.create_function(
        FunctionName=refused_fn, KMSKeyArn=key["KeyId"], **common
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{key['KeyId']}' at 'kMSKeyArn' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()",
    ), f"a bare key id was refused with {got!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=refused_fn))
    assert missing == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused_fn}",
    ), f"the refused create left a readable function: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
