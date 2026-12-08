"""update-function-configuration-naming-a-disabled-kms-key-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-naming-a-disabled-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["lambda"]

_SOURCE = """\
import os


def handler(event, context):
    return {"env": os.environ.get("MARK"), "n": event.get("n")}
"""


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration naming a disabled customer key is refused and leaves the function
    on its old encryption, still serving; once the key is enabled the same update applies it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/encrypt-zip-package.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionConfiguration.html
    """
    lam = ctx.client("lambda")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key_arn = _own_key(ctx, kms)
    # Disabled while nothing uses it: the refusal is synchronous and no resource holds the key.
    kms.disable_key(KeyId=key_arn)
    _wait_for(
        lambda: kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"],
        lambda s: s == "Disabled", budget_s=60, what="the key Disabled",
    )

    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-kmsdis-")
    mark = ctx.unique_name("m-")
    _make_function(
        ctx, lam, logs, fn,
        Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip("index.py", _SOURCE)}, MemorySize=128, Timeout=15,
        Environment={"Variables": {"MARK": mark}},
        Tags={"sim2real": CHECK},
    )
    control = _call(lam, fn, 1)
    assert control == (200, None, {"env": mark, "n": 1}), f"positive control returned {control!r}"

    code, message = _refusal(
        lambda: lam.update_function_configuration(FunctionName=fn, KMSKeyArn=key_arn)
    )
    assert (code, message) == (
        "InvalidParameterValueException",
        "Lambda was unable to encrypt your environment variables because the KMS key used is "
        "disabled. Please check your KMS key settings. KMS Exception: DisabledException "
        f"KMS Message: {key_arn} is disabled.",
    ), f"the update naming a disabled key was refused with {(code, message)!r}"

    unchanged = _settled(lam, fn)
    assert "KMSKeyArn" not in unchanged, (
        f"the refused update left KMSKeyArn {unchanged.get('KMSKeyArn')!r} on the function"
    )
    still = _call(lam, fn, 2)
    assert still == (200, None, {"env": mark, "n": 2}), f"after the refusal the function returned {still!r}"

    kms.enable_key(KeyId=key_arn)
    _wait_for(
        lambda: kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled", budget_s=60, what="the key Enabled",
    )
    applied = _apply_key(lam, fn, key_arn)
    assert applied.get("KMSKeyArn") == key_arn, (
        f"with the key enabled the update answered KMSKeyArn {applied.get('KMSKeyArn')!r}"
    )
    _settled(lam, fn)
    read = lam.get_function_configuration(FunctionName=fn)
    assert read.get("KMSKeyArn") == key_arn, (
        f"GetFunctionConfiguration reports KMSKeyArn {read.get('KMSKeyArn')!r} after the accepted update"
    )
    served = _call(lam, fn, 3)
    assert served == (200, None, {"env": mark, "n": 3}), f"under the enabled key the function returned {served!r}"


def _apply_key(lam, fn: str, key_arn: str) -> dict:
    """The identical update, retried only while the refusal it just lifted is still seen."""
    for attempt in range(8):
        try:
            return lam.update_function_configuration(FunctionName=fn, KMSKeyArn=key_arn)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "is disabled" not in err.get(
                "Message", ""
            ) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _call(lam, fn: str, n: int):
    """Invoke synchronously; (status, function error, decoded payload)."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"n": n}).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


def _zip(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _own_key(ctx, kms) -> str:
    """A symmetric key of this check's own, scheduled for deletion as the last cleanup step."""
    key = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return key["Arn"]


def _own_role(ctx) -> str:
    """An execution role that grants nothing: the handler reads only its own environment."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kmsdis-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _drop_function(lam, name: str) -> None:
    """Delete the function and read until it is gone, so the key outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 120s after its delete")
        time.sleep(2)


def _make_function(ctx, lam, logs, name: str, **kwargs) -> None:
    """CreateFunction, retrying only while the new role cannot yet be assumed; waits for Active."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, **kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda: _drop_function(lam, name))
    _settled(lam, name)


def _settled(lam, name: str) -> dict:
    """Read until the function is Active with no update in flight."""
    return _wait_for(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
        budget_s=180, what=f"{name} Active and settled",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
