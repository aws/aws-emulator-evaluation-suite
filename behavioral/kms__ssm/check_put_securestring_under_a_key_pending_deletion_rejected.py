"""put-securestring-under-a-key-pending-deletion-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-securestring-under-a-key-pending-deletion-rejected"
GROUP = "kms-key-state"
SERVICES = ["kms", "ssm"]

_VALUE = "value-for-a-key-in-pending-deletion"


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


def _teardown(undo, *gone):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _schedule_unless_pending(kms, key_id):
    """Schedule the key's deletion unless the check left it pending already."""
    if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
        return
    _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutParameter refuses a SecureString under a key that is pending deletion and creates nothing;
    once the deletion is cancelled and the key re-enabled, the same write succeeds under that key.
    """
    _FAILED_TEARDOWNS.clear()
    kms, ssm = ctx.client("kms"), ctx.client("ssm")

    key = kms.create_key(
        Description="sim2real key scheduled for deletion before any use",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    _on_cleanup(ctx, _teardown(lambda: _schedule_unless_pending(kms, key_id), "NotFoundException"))

    # No resource uses the key yet, so scheduling its deletion affects nothing else.
    scheduled = _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    assert scheduled["KeyState"] == "PendingDeletion", (
        f"ScheduleKeyDeletion must leave the key PendingDeletion, got {scheduled['KeyState']!r}"
    )

    name = "/" + ctx.unique_name("sim2real-xsvc-pending-")
    _on_cleanup(ctx, _teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    code, message = _refusal(
        lambda: ssm.put_parameter(Name=name, Value=_VALUE, Type="SecureString", KeyId=key_id)
    )
    assert code == "InvalidKeyId", f"expected InvalidKeyId, got {code!r}: {message!r}"
    assert f"{key_arn} is pending deletion" in message, (
        f"the refusal must name the key and its pending deletion, got {message!r}"
    )

    absent = _refusal(lambda: ssm.get_parameter(Name=name))
    assert absent == ("ParameterNotFound", ""), (
        f"the refused write must create no parameter, but GetParameter answered {absent!r}"
    )

    kms.cancel_key_deletion(KeyId=key_id)
    kms.enable_key(KeyId=key_id)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"the restored key must be Enabled, got {state!r}"

    put = ssm.put_parameter(Name=name, Value=_VALUE, Type="SecureString", KeyId=key_id,
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert put["Version"] == 1, f"the restored write must mint version 1, got {put!r}"

    raw = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]["Value"]
    out = kms.decrypt(
        CiphertextBlob=base64.b64decode(raw),
        EncryptionContext={"PARAMETER_ARN": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{name}"},
    )
    assert (out["KeyId"], out["Plaintext"].decode()) == (key_arn, _VALUE), (
        f"the accepted write must be stored under the restored key, got "
        f"{(out['KeyId'], out['Plaintext'].decode())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
