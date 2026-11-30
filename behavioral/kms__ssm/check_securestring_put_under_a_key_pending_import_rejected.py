"""securestring-put-under-a-key-pending-import-rejected."""

from __future__ import annotations

import base64
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "securestring-put-under-a-key-pending-import-rejected"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

_SECRET = "imported-material-guards-this-value"
#: The separator before the KMS service details SSM appends to the KMS message.
_KMS_DETAILS = " (Service: "
#: Upper bound on waiting for a key-state change to reach the parameter write path.
_STATE_WAIT_S = 60.0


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


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutParameter SecureString under a key awaiting imported material fails with InvalidKeyId.

    Nothing is stored; once the material is imported the same write succeeds and KMS decrypts it.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html
    """
    _FAILED_TEARDOWNS.clear()
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc

    kms = ctx.client("kms")
    ssm = ctx.client("ssm")

    created = kms.create_key(
        Description="sim2real-xsvc external-origin key for a parameter",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Origin="EXTERNAL",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = created["Arn"]
    _on_cleanup(ctx, lambda arn=key_arn: _retire_key(kms, arn))
    assert created["KeyState"] == "PendingImport" and created["Origin"] == "EXTERNAL", (
        f"CreateKey Origin=EXTERNAL must return KeyState 'PendingImport', Origin 'EXTERNAL'; "
        f"got {created['KeyState']!r}, {created['Origin']!r}"
    )

    name = "/" + ctx.unique_name("sim2real-xsvc-pending-import-")
    _on_cleanup(ctx, lambda n=name: _drop_parameter(ssm, n))

    def write():
        return ssm.put_parameter(
            Name=name,
            Value=_SECRET,
            Type="SecureString",
            KeyId=key_arn,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    code, message = _refusal(write)
    head, _, details = message.partition(_KMS_DETAILS)
    want = ("InvalidKeyId", f"{key_arn} is pending import.")
    assert (code, head) == want, (
        f"a SecureString write under a PendingImport key must be refused as {want!r} "
        f"before the KMS details; got {(code, message)!r}"
    )
    assert "KMSInvalidStateException" in details, (
        f"the refusal must name KMS's KMSInvalidStateException in its details; got {message!r}"
    )
    listed = _named(ssm, name)
    assert listed == [], f"the refused write must store no parameter; DescribeParameters {listed!r}"

    # Restore: wrap fresh 256-bit material under the KMS-issued public key and import it.
    params = kms.get_parameters_for_import(
        KeyId=key_arn, WrappingAlgorithm="RSAES_OAEP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    public_key = serialization.load_der_public_key(params["PublicKey"])
    wrapped = public_key.encrypt(
        os.urandom(32),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    kms.import_key_material(
        KeyId=key_arn,
        ImportToken=params["ImportToken"],
        EncryptedKeyMaterial=wrapped,
        ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
    )
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"ImportKeyMaterial must leave the key 'Enabled'; got {state!r}"

    stored = _until_written(ctx, write)
    assert stored["Version"] == 1, f"the first accepted write must be version 1; got {stored!r}"

    plain = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert (plain["Type"], plain["Value"]) == ("SecureString", _SECRET), (
        f"GetParameter WithDecryption must return the written SecureString; "
        f"got {(plain['Type'], plain['Value'])!r}"
    )

    # KMS itself opens the stored ciphertext, under the parameter's ARN as encryption context.
    sealed = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
    opened = kms.decrypt(
        CiphertextBlob=base64.b64decode(sealed["Value"]),
        EncryptionContext={"PARAMETER_ARN": sealed["ARN"]},
    )
    assert (opened["KeyId"], opened["Plaintext"]) == (key_arn, _SECRET.encode()), (
        f"KMS Decrypt of the stored ciphertext must name the imported key and yield the value; "
        f"got KeyId matches={opened['KeyId'] == key_arn!r}, plaintext={opened['Plaintext']!r}"
    )


def _refusal(call):
    """``(code, message)`` the call is refused with; success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _until_written(ctx, call):
    """Repeat the write while the imported key's state propagates; other refusals raise."""
    left = ctx.time_left()
    wait_s = _STATE_WAIT_S if left is None else max(5.0, min(_STATE_WAIT_S, left - 30.0))
    deadline = time.monotonic() + wait_s
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyId" or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * 1.5**attempt, 10.0))
    raise AssertionError(f"the write was still refused after the key became usable ({wait_s:.0f}s)")


def _named(ssm, name):
    """Parameters whose name equals ``name``, read across every page."""
    found = []
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )
    for page in pages:
        found.extend(p["Name"] for p in page["Parameters"])
    return found


def _drop_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _retire_key(kms, arn):
    """Schedule the key's deletion at the minimum window, unless it is already scheduled."""
    if kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"] != "PendingDeletion":
        _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
