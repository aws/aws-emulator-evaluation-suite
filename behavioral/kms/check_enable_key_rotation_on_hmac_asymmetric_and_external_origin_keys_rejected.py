"""enable-key-rotation-on-hmac-asymmetric-and-external-origin-keys-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-key-rotation-on-hmac-asymmetric-and-external-origin-keys-rejected"
GROUP = "rotation"
SERVICES = ["kms"]


def _new_key(ctx, kms, **kwargs):
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-kms-rot-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **kwargs,
    )["KeyMetadata"]

    def schedule(key_id=key["KeyId"]):
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise

    ctx.on_cleanup(schedule)
    key_id = key["KeyId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId not of the UUID form: {key_id!r}"
    )
    arn_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}"
    assert re.fullmatch(arn_form, key["Arn"]), f"CreateKey returned an Arn not naming the key: {key['Arn']!r}"
    return key


def _refusal(fn):
    """(Error.Code, Error.Message) of a call expected to fail; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _rotation_enabled(ctx, kms, key_id, want):
    """Poll GetKeyRotationStatus until it reads ``want``; rotation status is eventually consistent."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        status = kms.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"]
        if status is want:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"KeyRotationEnabled stayed {status!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Automatic rotation is only for symmetric keys whose material KMS generated: EnableKeyRotation
    on an HMAC, an asymmetric or an EXTERNAL-origin key is refused and its rotation stays off.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/rotating-keys-enable.html
    """
    kms = ctx.client("kms")

    # Control: a symmetric key with KMS-generated material accepts automatic rotation.
    symmetric = _new_key(ctx, kms)
    kms.enable_key_rotation(KeyId=symmetric["KeyId"])
    _rotation_enabled(ctx, kms, symmetric["KeyId"], True)

    hmac = _new_key(ctx, kms, KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC")
    asymmetric = _new_key(ctx, kms, KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")
    # These two refusals carry no message text.
    for label, key in (("HMAC_256", hmac), ("ECC_NIST_P256", asymmetric)):
        got = _refusal(lambda k=key["KeyId"]: kms.enable_key_rotation(KeyId=k))
        assert got == ("UnsupportedOperationException", ""), f"EnableKeyRotation on a {label} key gave {got!r}"
        got = _refusal(
            lambda k=key["KeyId"]: kms.enable_key_rotation(KeyId=k, RotationPeriodInDays=90)
        )
        assert got == ("UnsupportedOperationException", ""), (
            f"EnableKeyRotation with RotationPeriodInDays=90 on a {label} key gave {got!r}"
        )

    external = _new_key(ctx, kms, Origin="EXTERNAL")
    expected = (
        "UnsupportedOperationException",
        f"{external['Arn']} origin is EXTERNAL which is not valid for this operation.",
    )
    got = _refusal(lambda: kms.enable_key_rotation(KeyId=external["KeyId"]))
    assert got == expected, f"EnableKeyRotation on an EXTERNAL-origin key: expected {expected!r}, got {got!r}"
    got = _refusal(lambda: kms.disable_key_rotation(KeyId=external["KeyId"]))
    assert got == expected, f"DisableKeyRotation on an EXTERNAL-origin key: expected {expected!r}, got {got!r}"

    # The refused keys still report rotation off, read on its own, after the control has turned on.
    for label, key in (("HMAC_256", hmac), ("ECC_NIST_P256", asymmetric), ("EXTERNAL", external)):
        status = kms.get_key_rotation_status(KeyId=key["KeyId"])
        assert status["KeyRotationEnabled"] is False, f"the {label} key reports rotation {status!r}"
        assert "RotationPeriodInDays" not in status, f"the {label} key reports a rotation period: {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
