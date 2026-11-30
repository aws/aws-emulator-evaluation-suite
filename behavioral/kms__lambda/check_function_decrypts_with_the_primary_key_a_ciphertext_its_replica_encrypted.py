"""function-decrypts-with-the-primary-key-a-ciphertext-its-replica-encrypted."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-decrypts-with-the-primary-key-a-ciphertext-its-replica-encrypted"
GROUP = "kms-lambda"
SERVICES = ["kms", "lambda"]

# A replica needs a second Region of the same account: the first of these that is not the run's.
# It is the only resource outside the run's Region; the function decrypts in its own.
_SECOND_REGIONS = ("us-east-1", "us-east-2")

_HANDLER = """
import base64

import boto3


def handler(event, context):
    kms = boto3.client("kms")
    out = kms.decrypt(
        CiphertextBlob=base64.b64decode(event["blob"]),
        EncryptionContext={"order": event["order"]},
        KeyId=event["key"],
    )
    return {"plaintext": out["Plaintext"].decode(), "key": out["KeyId"]}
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


def _retire_keys(queue: list) -> None:
    """Retire the queued keys, newest first, as run()'s first-registered and so last teardown.

    The first failure stops the rest, leaving their keys enabled.
    """
    while queue:
        queue.pop()()


def _replica_region(ctx) -> str:
    return next(r for r in _SECOND_REGIONS if r != ctx.region)


def _bound(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 90.0))


def _schedule_deletion(kms, key_id: str):
    def undo() -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _remove_function(lam, name: str) -> None:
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
            raise AssertionError("the function outlived its delete by 40s")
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


def _drop_role(iam, role: str, policy_name: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Related multi-Region keys share key material: a ciphertext a replica encrypts in another
    Region decrypts inside a function through the primary in the function's own Region, and an
    unrelated key in that Region refuses the same ciphertext.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    kms = ctx.client("kms")
    replica_region = _replica_region(ctx)
    kms_far = ctx.client("kms", region=replica_region)
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    primary = kms.create_key(
        Description="sim2real-xsvc multi-Region primary decrypted by a function",
        MultiRegion=True, Tags=tag,
    )["KeyMetadata"]
    primary_arn = primary["Arn"]
    key_retirements.append(_schedule_deletion(kms, primary_arn))

    replica_arn = kms.replicate_key(
        KeyId=primary_arn, ReplicaRegion=replica_region,
        Description="sim2real-xsvc replica that encrypts for a function", Tags=tag,
    )["ReplicaKeyMetadata"]["Arn"]
    key_retirements.append(_schedule_deletion(kms_far, replica_arn))

    deadline = time.monotonic() + _bound(ctx, 180.0)
    while True:
        state = kms_far.describe_key(KeyId=replica_arn)["KeyMetadata"]["KeyState"]
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"the replica stayed {state!r} and never became Enabled"
        time.sleep(2)

    order = ctx.unique_name("order-")
    secret = ctx.unique_name("payload-")
    sealed = kms_far.encrypt(
        KeyId=replica_arn, Plaintext=secret.encode(), EncryptionContext={"order": order},
    )
    assert sealed["KeyId"] == replica_arn, "the replica's Encrypt named a key other than the replica"

    role = ctx.unique_name("sim2real-xsvc-mrk-dec-")
    policy_name = "decrypt-with-primary"
    _on_cleanup(ctx, lambda: _drop_role(iam, role, policy_name))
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
            "Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": primary_arn}],
        }),
    )

    fn = ctx.unique_name("sim2real-xsvc-mrk-dec-fn-")
    _on_cleanup(ctx, lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _on_cleanup(ctx, lambda: _remove_function(lam, fn))
    deadline = time.monotonic() + _bound(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _package()}, Timeout=15, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role is not assumable by Lambda until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    event = json.dumps({
        "blob": base64.b64encode(sealed["CiphertextBlob"]).decode(),
        "order": order,
        "key": primary_arn,
    }).encode()
    deadline = time.monotonic() + _bound(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        resp = lam.invoke(FunctionName=fn, Payload=event)
        body = json.loads(resp["Payload"].read().decode())
        if "FunctionError" not in resp:
            break
        # Only the role's kms:Decrypt grant still propagating is waited out.
        assert body.get("errorType") == "ClientError" and "AccessDenied" in body.get(
            "errorMessage", ""), f"the handler failed: {body!r}"
        assert time.monotonic() + delay < deadline, f"Decrypt stayed denied: {body!r}"
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    else:
        raise AssertionError("the function never decrypted the replica's ciphertext")

    assert body["plaintext"] == secret, (
        f"the primary decrypted the replica's ciphertext to {body['plaintext']!r}, not the plaintext"
    )
    assert body["key"] == primary_arn, (
        "Decrypt inside the function named a key other than the primary in the function's Region"
    )

    unrelated_arn = kms.create_key(
        Description="sim2real-xsvc key unrelated to the replica", Tags=tag,
    )["KeyMetadata"]["Arn"]
    key_retirements.append(_schedule_deletion(kms, unrelated_arn))
    try:
        kms.decrypt(
            CiphertextBlob=sealed["CiphertextBlob"], EncryptionContext={"order": order},
            KeyId=unrelated_arn,
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("a key unrelated to the replica decrypted the replica's ciphertext")
    assert got == (
        "IncorrectKeyException",
        "The key ID in the request does not identify a CMK that can perform this operation.",
    ), (
        f"Decrypt of the replica's ciphertext through an unrelated key gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
