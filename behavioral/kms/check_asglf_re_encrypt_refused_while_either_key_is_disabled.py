"""asglf-re-encrypt-refused-while-either-key-is-disabled."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-re-encrypt-refused-while-either-key-is-disabled"
GROUP = "negative-boundary"
SERVICES = ["kms"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """ReEncrypt is refused DisabledException naming whichever key is disabled, the source or the
    destination, and succeeds once both are enabled, yielding ciphertext only the destination decrypts.
    """
    kms = ctx.client("kms")
    src = _key(ctx, "src")
    dst = _key(ctx, "dst")
    plaintext = b"asglf-encrypted-root-volume-data-key"
    blob = kms.encrypt(KeyId=src["KeyId"], Plaintext=plaintext)["CiphertextBlob"]

    # Positive control: with both keys enabled, ReEncrypt moves the ciphertext to the destination.
    first = kms.re_encrypt(CiphertextBlob=blob, DestinationKeyId=dst["KeyId"])
    assert (first["SourceKeyId"], first["KeyId"]) == (src["Arn"], dst["Arn"]), (
        f"ReEncrypt reported source {first['SourceKeyId']!r} and destination {first['KeyId']!r}"
    )

    for disabled, label in ((dst, "destination"), (src, "source")):
        kms.disable_key(KeyId=disabled["KeyId"])
        state = kms.describe_key(KeyId=disabled["KeyId"])["KeyMetadata"]["KeyState"]
        assert state == "Disabled", (
            f"the {label} key's KeyState was {state!r} after DisableKey, expected 'Disabled'"
        )
        got = _error(lambda: kms.re_encrypt(CiphertextBlob=blob, DestinationKeyId=dst["KeyId"]))
        expected = ("DisabledException", f"{disabled['Arn']} is disabled.")
        assert got == expected, (
            f"ReEncrypt with the {label} key disabled was answered {got!r}, expected {expected!r}"
        )
        kms.enable_key(KeyId=disabled["KeyId"])
        state = kms.describe_key(KeyId=disabled["KeyId"])["KeyMetadata"]["KeyState"]
        assert state == "Enabled", (
            f"the {label} key's KeyState was {state!r} after EnableKey, expected 'Enabled'"
        )

    again = kms.re_encrypt(CiphertextBlob=blob, DestinationKeyId=dst["KeyId"])
    assert again["KeyId"] == dst["Arn"], f"after re-enabling, ReEncrypt targeted {again['KeyId']!r}"
    out = kms.decrypt(CiphertextBlob=again["CiphertextBlob"])
    assert (out["KeyId"], out["Plaintext"]) == (dst["Arn"], plaintext), (
        f"the re-encrypted blob decrypted under {out['KeyId']!r} to {out['Plaintext']!r}"
    )
    got = _error(lambda: kms.decrypt(CiphertextBlob=again["CiphertextBlob"], KeyId=src["KeyId"]))
    expected = ("IncorrectKeyException",
                "The key ID in the request does not identify a CMK that can perform this operation.")
    assert got == expected, (
        f"decrypting the destination's ciphertext under the source key was answered {got!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES if the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real:managed", "TagValue": "true"}])["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=meta["KeyId"], PendingWindowInDays=7))
    return meta


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
