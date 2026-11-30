"""create-secret-binary-larger-than-65536-bytes-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-binary-larger-than-65536-bytes-rejected"
GROUP = "binary-value-bounds"
SERVICES = ["secretsmanager"]

_BINARY_MAX = 65536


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


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _blob(size: int) -> bytes:
    """``size`` bytes cycling through every byte value, so no value is special-cased."""
    return (bytes(range(256)) * (size // 256 + 1))[:size]


def _digest(data: bytes) -> str:
    """A short fingerprint for messages; secret material never enters one."""
    return hashlib.sha256(data).hexdigest()[:16]


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A 65536-byte SecretBinary is stored and read back byte for byte, while 65537 bytes is
    refused by CreateSecret, which creates nothing, and by PutSecretValue, which adds no version.
    """
    sm = ctx.client("secretsmanager")
    kept = ctx.unique_name("sim2real-binary-bound-")
    refused = ctx.unique_name("sim2real-binary-over-")
    at_limit = _blob(_BINARY_MAX)
    over = _blob(_BINARY_MAX + 1)
    tag = [{"Key": "sim2real", "Value": CHECK}]
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'secretBinary' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_BINARY_MAX}",
    )

    created = sm.create_secret(
        Name=kept, SecretBinary=at_limit, Description="sim2real binary value bound", Tags=tag
    )
    arn = created["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    read = sm.get_secret_value(SecretId=arn)
    assert read["SecretBinary"] == at_limit, (
        f"read back {len(read['SecretBinary'])} bytes with digest {_digest(read['SecretBinary'])}, "
        f"expected {_BINARY_MAX} bytes with digest {_digest(at_limit)}"
    )
    assert "SecretString" not in read, "a binary secret also returned a SecretString"

    # Registered before the refused create, so a wrongly accepted secret is still removed.
    ctx.on_cleanup(
        _teardown(
            lambda n=refused: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    got = _refusal(lambda: sm.create_secret(Name=refused, SecretBinary=over, Tags=tag))
    assert got == expected, f"a {_BINARY_MAX + 1}-byte SecretBinary gave {got!r}"
    missing = _refusal(lambda: sm.describe_secret(SecretId=refused))
    assert missing == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the refused create left a readable secret behind: describe gave {missing!r}"
    )

    got = _refusal(lambda: sm.put_secret_value(SecretId=arn, SecretBinary=over))
    assert got == expected, f"putting a {_BINARY_MAX + 1}-byte SecretBinary gave {got!r}"
    versions = sm.list_secret_version_ids(SecretId=arn)["Versions"]
    assert [v["VersionId"] for v in versions] == [created["VersionId"]], (
        f"the secret has {len(versions)} version(s) after the refused put, expected 1"
    )
    current = sm.get_secret_value(SecretId=arn)
    assert current["VersionId"] == created["VersionId"], "AWSCURRENT moved after the refused put"
    assert current["SecretBinary"] == at_limit, (
        f"the current value changed to digest {_digest(current['SecretBinary'])} after the refused put"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
