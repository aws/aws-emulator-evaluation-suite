"""data-key-without-plaintext-byte-length-ceiling-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-key-without-plaintext-byte-length-ceiling-rejected"
GROUP = "data-key-limits"
SERVICES = ["kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateDataKeyWithoutPlaintext wraps a data key of exactly 1024 bytes, the documented
    NumberOfBytes ceiling, that Decrypt unwraps to 1024 bytes, and refuses 1025 bytes.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKeyWithoutPlaintext.html
    """
    kms = ctx.client("kms")
    tag_value = ctx.unique_name("sim2real-dkwp-bytes-")
    created = kms.create_key(
        Description=tag_value,
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": tag_value}],
    )["KeyMetadata"]
    key_arn = created["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=key_arn: kms.schedule_key_deletion(KeyId=arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    context = {"purpose": "byte-length-ceiling"}
    at_ceiling = kms.generate_data_key_without_plaintext(
        KeyId=key_arn, NumberOfBytes=1024, EncryptionContext=context
    )
    assert "Plaintext" not in at_ceiling, (
        f"the response carried a plaintext data key: keys {sorted(at_ceiling)!r}"
    )
    assert at_ceiling["KeyId"] == key_arn, (
        f"the data key was wrapped under {at_ceiling['KeyId']!r}, not the requested key"
    )

    unwrapped = kms.decrypt(CiphertextBlob=at_ceiling["CiphertextBlob"], EncryptionContext=context)
    assert unwrapped["KeyId"] == key_arn, (
        f"Decrypt attributed the data key to {unwrapped['KeyId']!r}, not the wrapping key"
    )
    assert len(unwrapped["Plaintext"]) == 1024, (
        f"the unwrapped data key is {len(unwrapped['Plaintext'])!r} bytes, expected 1024"
    )

    code, message = _refusal(
        lambda: kms.generate_data_key_without_plaintext(
            KeyId=key_arn, NumberOfBytes=1025, EncryptionContext=context
        )
    )
    assert code == "ValidationException", f"NumberOfBytes=1025 was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value '1025' at 'numberOfBytes' failed to satisfy "
        "constraint: Member must have value less than or equal to 1024"
    ), f"NumberOfBytes=1025 was refused with message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
