"""create-function-source-kms-key-arn-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-source-kms-key-arn-pattern-rejected"
GROUP = "encryption"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'echo': event.get('word')}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _delete_function_and_wait(lam, name: str) -> None:
    """Delete the function, then poll until it is gone so its key outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _key_policy(account: str) -> str:
    """The account administers the key; Lambda may wrap and unwrap the package data key."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": account}, "Action": "kms:*",
             "Resource": "*"},
            {"Sid": "FunctionPackageKeyUse", "Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*"},
        ],
    })


def _create(lam, **kwargs):
    """CreateFunction, retried while a fresh role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a Code.SourceKMSKeyArn that is a bare key id rather than an ARN and
    creates nothing; the key's ARN is accepted, reported by GetFunction and the code runs.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key = kms.create_key(
        Description=f"sim2real-{CHECK}",
        Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    # Registered first so it runs last, after every function using the key is gone.
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))

    role = ctx.unique_name("sim2real-srckms-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    good = ctx.unique_name("sim2real-srckms-ok-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good}"))
    good_arn = _create(
        lam, FunctionName=good, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package(), "SourceKMSKeyArn": key_arn}, Tags={"sim2real": CHECK},
    )["FunctionArn"]
    ctx.on_cleanup(lambda: _delete_function_and_wait(lam, good))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=good, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    bad = ctx.unique_name("sim2real-srckms-bad-")
    # Registered before the call: a target that wrongly accepts it must not leak the function.
    ctx.on_cleanup(lambda: _delete_function_and_wait(lam, bad))
    code, message = _refusal(lambda: lam.create_function(
        FunctionName=bad, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package(), "SourceKMSKeyArn": key_id}, Tags={"sim2real": CHECK},
    ))
    expected = (
        f"1 validation error detected: Value '{key_id}' at 'code.sourceKMSKeyArn' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a bare key id as SourceKMSKeyArn gave {code!r}: {message!r}"
    )
    absent = _refusal(lambda: lam.get_function(FunctionName=bad))
    arn_prefix = good_arn.rsplit(":", 1)[0]
    assert absent == ("ResourceNotFoundException", f"Function not found: {arn_prefix}:{bad}"), (
        f"reading the refused function gave {absent!r}"
    )

    stored = lam.get_function(FunctionName=good)["Code"].get("SourceKMSKeyArn")
    assert stored == key_arn, f"GetFunction reported SourceKMSKeyArn {stored!r}, not the key's ARN"
    out = lam.invoke(FunctionName=good, Payload=json.dumps({"word": "kms"}).encode())
    payload = json.loads(out["Payload"].read())
    assert "FunctionError" not in out and payload == {"echo": "kms"}, (
        f"the function built from the key-encrypted package returned {payload!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
