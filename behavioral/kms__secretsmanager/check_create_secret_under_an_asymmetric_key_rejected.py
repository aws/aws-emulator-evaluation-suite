"""create-secret-under-an-asymmetric-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-under-an-asymmetric-key-rejected"
GROUP = "customer-key-type"
SERVICES = ["kms", "secretsmanager"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises, the message cut before any trailing
    ``(Service: ...)`` transport detail; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.split(" (Service: ", 1)[0]
    raise AssertionError(f"the call was expected to be refused, but it succeeded: {result!r}")


def _key(ctx, kms, spec: str) -> str:
    """An ENCRYPT_DECRYPT key of ``spec``, scheduled for deletion last; returns its ARN."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc {spec} key for a secret",
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _retire_key(kms, k))
    return meta["Arn"]


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _secret_gone(sm, name: str) -> None:
    """Force-delete the secret by name and wait until DescribeSecret answers not-found."""
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            sm.describe_secret(SecretId=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"secret {name} still described 40s after a forced delete")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Secrets Manager encrypts only under a symmetric key: CreateSecret with an RSA encryption key is
    refused and stores nothing, while the same request under a symmetric key stores the value.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")

    rsa_arn = _key(ctx, kms, "RSA_2048")
    symmetric_arn = _key(ctx, kms, "SYMMETRIC_DEFAULT")

    refused_name = ctx.unique_name("sim2real-xsvc-rsakey-")
    ctx.on_cleanup(lambda n=refused_name: _secret_gone(sm, n))
    got = _refusal(lambda: sm.create_secret(
        Name=refused_name,
        KmsKeyId=rsa_arn,
        SecretString="value-under-rsa",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == ("InvalidRequestException", "You cannot generate a data key with an asymmetric CMK"), (
        f"CreateSecret under the RSA key answered {got!r}"
    )
    absent = _refusal(lambda: sm.describe_secret(SecretId=refused_name))
    assert absent == (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret.",
    ), f"after the refused create, DescribeSecret answered {absent!r}"

    stored_name = ctx.unique_name("sim2real-xsvc-symkey-")
    ctx.on_cleanup(lambda n=stored_name: _secret_gone(sm, n))
    value = f"value-of-{stored_name}"
    sm.create_secret(
        Name=stored_name,
        KmsKeyId=symmetric_arn,
        SecretString=value,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    read = sm.get_secret_value(SecretId=stored_name)["SecretString"]
    assert read == value, f"the secret under the symmetric key read back {read!r}, expected {value!r}"
    described = sm.describe_secret(SecretId=stored_name)
    assert described.get("KmsKeyId") == symmetric_arn, (
        f"DescribeSecret KmsKeyId is {described.get('KmsKeyId')!r}, expected the symmetric key ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
