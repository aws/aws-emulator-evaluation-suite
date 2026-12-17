"""create-function-with-a-kms-key-pending-deletion-rejected-until-deletion-is-cancelled."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-with-a-kms-key-pending-deletion-rejected-until-deletion-is-cancelled"
GROUP = "kms-lambda"
SERVICES = ["kms", "lambda"]

_SOURCE = """
import os


def handler(event, context):
    return {"note": os.environ.get("NOTE")}
"""


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _limit(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 90.0))


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; an accepted call raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _delete_key_later(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key the check left pending deletion is already where this puts it."""
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response["Error"]["Code"] not in ("NotFoundException", "KMSInvalidStateException"):
            raise


def _delete_and_confirm(lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("function still readable 40s after DeleteFunction")
        time.sleep(2)


def _reap_log_group(logs, name: str, budget_s: float = 30.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _clear_role(iam, role: str, policy_name: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a KMSKeyArn whose key is pending deletion and creates nothing; once
    the deletion is cancelled and the key enabled, the identical call succeeds and decrypts.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    key_arn = kms.create_key(
        Description="sim2real-xsvc key scheduled for deletion before a function names it",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _delete_key_later(kms, key_arn))

    role = ctx.unique_name("sim2real-xsvc-pend-role-")
    policy_name = "decrypt-note"
    _on_cleanup(ctx, lambda: _clear_role(iam, role, policy_name))
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role, PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}],
        }),
    )

    fn = ctx.unique_name("sim2real-xsvc-pend-fn-")
    note = ctx.unique_name("note-")

    def create(**extra):
        return lam.create_function(
            FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
            Code={"ZipFile": _zip()}, Timeout=10,
            Environment={"Variables": {"NOTE": note}}, Tags={"sim2real": CHECK}, **extra,
        )

    # The legal neighbour without a customer key: it proves the role is assumable before the
    # refused call, so the refusal can only be about the key.
    _on_cleanup(ctx, lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _on_cleanup(ctx, lambda: _delete_and_confirm(lam, fn))
    deadline = time.monotonic() + _limit(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            create()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    assert "KMSKeyArn" not in lam.get_function_configuration(FunctionName=fn), (
        "a function created without KMSKeyArn reports a customer key"
    )
    _delete_and_confirm(lam, fn)

    _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7)
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"ScheduleKeyDeletion left the key {state!r}"

    got = _refusal(lambda: create(KMSKeyArn=key_arn))
    assert got == (
        "InvalidParameterValueException",
        "Lambda was unable to encrypt your environment variables because the KMS key used is an "
        "invalid state for Encrypt. Please check your KMS key settings.KMS Exception: "
        f"KMSInvalidStateException KMS Message: {key_arn} is pending deletion.",
    ), f"a key pending deletion gave {got!r}"
    code, _ = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert code == "ResourceNotFoundException", (
        f"after the refused CreateFunction, GetFunction answered {code!r}: a function exists"
    )

    kms.cancel_key_deletion(KeyId=key_arn)
    kms.enable_key(KeyId=key_arn)
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"after CancelKeyDeletion and EnableKey the key is {state!r}"

    create(KMSKeyArn=key_arn)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    assert lam.get_function_configuration(FunctionName=fn)["KMSKeyArn"] == key_arn, (
        "the restored function does not report the key it was created with"
    )

    deadline = time.monotonic() + _limit(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            resp = lam.invoke(FunctionName=fn, Payload=b"{}")
            break
        except ClientError as exc:
            # The role's kms:Decrypt grant may still be propagating on the first cold start.
            if exc.response["Error"]["Code"] != "KMSAccessDeniedException":
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    else:
        raise AssertionError("the restored function never decrypted its environment")
    body = json.loads(resp["Payload"].read().decode())
    assert "FunctionError" not in resp and body == {"note": note}, (
        f"the restored function answered {body!r}, not its environment value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
