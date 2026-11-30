"""as2805-kek-validation-with-data-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "as2805-kek-validation-with-data-key-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

_ALL_WRAP_MODES = {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_tdes_key(ctx, usage: str) -> dict:
    """A fresh exportable TDES_2KEY key with ``usage``, scheduled for deletion at cleanup."""
    pc = ctx.client("payment-cryptography")
    created = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": _ALL_WRAP_MODES,
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-kekval-")}],
    )["Key"]
    arn = created["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
        "ResourceNotFoundException",
    ))
    return created


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An AS2805 KEK validation runs only under a TR31_K0 key: a K0 key's request and
    response agree on KRr, while the same request under a TR31_D0 data key is refused.
    """
    data = ctx.client("payment-cryptography-data")
    kek = _new_tdes_key(ctx, "TR31_K0_KEY_ENCRYPTION_KEY")
    dek = _new_tdes_key(ctx, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY")

    request = data.generate_as2805_kek_validation(
        KeyIdentifier=kek["KeyArn"],
        KekValidationType={"KekValidationRequest": {"DeriveKeyAlgorithm": "TDES_2KEY"}},
        RandomKeySendVariantMask="VARIANT_MASK_82",
    )
    assert request["KeyArn"] == kek["KeyArn"], "the validation request named a different key ARN"
    assert request["KeyCheckValue"] == kek["KeyCheckValue"], (
        f"request KCV {request['KeyCheckValue']!r} differs from the key's {kek['KeyCheckValue']!r}"
    )
    krs, krr = request["RandomKeySend"], request["RandomKeyReceive"]
    assert len(krs) == 32 and len(krr) == 32, (
        f"expected 32-hex KRs and KRr for a TDES_2KEY derivation, got {len(krs)} and {len(krr)}"
    )

    # The same KEK on the partner side turns this KRs into the KRr the request predicted.
    response = data.generate_as2805_kek_validation(
        KeyIdentifier=kek["KeyArn"],
        KekValidationType={"KekValidationResponse": {"RandomKeySend": krs}},
        RandomKeySendVariantMask="VARIANT_MASK_82",
    )
    assert response["RandomKeyReceive"] == krr, (
        f"the response computed KRr {response['RandomKeyReceive']!r}, the request expected {krr!r}"
    )

    err = _refusal(lambda: data.generate_as2805_kek_validation(
        KeyIdentifier=dek["KeyArn"],
        KekValidationType={"KekValidationRequest": {"DeriveKeyAlgorithm": "TDES_2KEY"}},
        RandomKeySendVariantMask="VARIANT_MASK_82",
    ))
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    expected = (
        "ValidationException",
        f"KeyUsage of the input key {dek['KeyArn']} is invalid for the operation.",
    )
    assert got == expected, f"a TR31_D0 key in a KEK validation gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
