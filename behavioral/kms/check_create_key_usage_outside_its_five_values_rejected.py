"""create-key-usage-outside-its-five-values-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-usage-outside-its-five-values-rejected"
GROUP = "key-usage"
SERVICES = ["kms"]

# The form KMS documents for the id of a single-Region key.
KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Each documented KeyUsage value with a key spec that accepts it.
USAGES = {
    "ENCRYPT_DECRYPT": "SYMMETRIC_DEFAULT",
    "SIGN_VERIFY": "ECC_NIST_P256",
    "GENERATE_VERIFY_MAC": "HMAC_256",
    "KEY_AGREEMENT": "ECC_NIST_P256",
    "ENCAPSULATE_DECAPSULATE": "ML_KEM_768",
}

ALGORITHM_FIELDS = (
    "EncryptionAlgorithms",
    "SigningAlgorithms",
    "MacAlgorithms",
    "KeyAgreementAlgorithms",
)


# The algorithm list DescribeKey fills for each usage; an ML-KEM key carries none of these.
FAMILY = {
    "ENCRYPT_DECRYPT": ("EncryptionAlgorithms",),
    "SIGN_VERIFY": ("SigningAlgorithms",),
    "GENERATE_VERIFY_MAC": ("MacAlgorithms",),
    "KEY_AGREEMENT": ("KeyAgreementAlgorithms",),
    "ENCAPSULATE_DECAPSULATE": (),
}


def _describe(kms, key_id: str) -> dict:
    """DescribeKey, retried a bounded number of times while a new key is not yet visible."""
    for attempt in range(8):
        try:
            return kms.describe_key(KeyId=key_id)["KeyMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("unreachable")


def _schedule_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion in 7 days; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _make_key(ctx, kms, **params) -> str:
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-key-usage-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **params,
    )
    key_id = made["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_deletion(kms, k))
    assert KEY_ID.fullmatch(key_id), f"CreateKey returned a KeyId of {len(key_id)} characters, not a UUID"
    return key_id


def _refusal(ctx, kms, **params) -> tuple[str, str]:
    """(code, message) of a CreateKey that must be refused; a key it makes anyway is scheduled
    for deletion and the success raises."""
    try:
        key_id = _make_key(ctx, kms, **params)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateKey with {params!r} was accepted and made {key_id!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKey takes exactly five KeyUsage values: each makes a key that reads back with that
    usage, and a value outside the set, its lower-case spelling included, is refused.
    """
    kms = ctx.client("kms")

    for usage, spec in USAGES.items():
        key_id = _make_key(ctx, kms, KeyUsage=usage, KeySpec=spec)
        meta = _describe(kms, key_id)
        observed = (
            meta["KeyUsage"],
            meta["KeySpec"],
            tuple(f for f in ALGORITHM_FIELDS if meta.get(f)),
        )
        assert observed == (usage, spec, FAMILY[usage]), (
            f"a {spec} key made for {usage} read back (usage, spec, algorithm lists) {observed!r}"
        )

    for value in ("ENCRYPT_ONLY", "encrypt_decrypt"):
        got = _refusal(ctx, kms, KeyUsage=value)
        # The enumeration AWS quotes in this message omits ENCAPSULATE_DECAPSULATE.
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{value}' at 'keyUsage' failed to satisfy "
            "constraint: Member must satisfy enum value set: "
            "[SIGN_VERIFY, ENCRYPT_DECRYPT, GENERATE_VERIFY_MAC, KEY_AGREEMENT]",
        ), f"KeyUsage {value!r} answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
