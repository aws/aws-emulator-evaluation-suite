"""create-key-cloudhsm-origin-without-custom-key-store-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-cloudhsm-origin-without-custom-key-store-rejected"
GROUP = "key-origin"
SERVICES = ["kms"]

_TAG = [{"TagKey": "sim2real", "TagValue": "cloudhsm-origin"}]
# A well-formed custom key store id that no account in this check owns.
_ABSENT_STORE = "cks-0000000000000000a"
_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _schedule_removal(kms, key_id):
    """Schedule the key for deletion at the 7-day minimum; an already pending key is confirmed."""

    def undo() -> None:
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

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Origin AWS_CLOUDHSM needs a CustomKeyStoreId naming an existing store and a symmetric spec;
    without one, with HMAC_256, or with an unknown store CreateKey is refused, while AWS_KMS works.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/create-cmk-keystore.html
    """
    kms = ctx.client("kms")
    stray: list[str] = []

    def remove_stray() -> None:
        for kid in stray:
            _schedule_removal(kms, kid)()

    ctx.on_cleanup(remove_stray)

    def attempt(**extra):
        answer = kms.create_key(
            Description=ctx.unique_name("sim2real-hsm-origin-"), Tags=_TAG, **extra
        )
        stray.append(answer["KeyMetadata"]["KeyId"])
        return answer

    control = kms.create_key(
        Origin="AWS_KMS", Description=ctx.unique_name("sim2real-hsm-origin-"), Tags=_TAG
    )
    key_id = control["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_schedule_removal(kms, key_id))
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a UUID"
    assert re.fullmatch(rf"arn:[^:]+:kms:{ctx.region}:{ctx.account}:key/{key_id}", meta["Arn"]), (
        f"CreateKey returned Arn {meta["Arn"]!r} for key {key_id!r}"
    )
    assert (meta["Origin"], meta["KeySpec"], meta["KeyState"]) == (
        "AWS_KMS", "SYMMETRIC_DEFAULT", "Enabled"
    ), f"control key reads {(meta['Origin'], meta['KeySpec'], meta['KeyState'])!r}"
    assert "CustomKeyStoreId" not in meta, (
        f"a key outside any custom key store reports CustomKeyStoreId {meta.get('CustomKeyStoreId')!r}"
    )
    plain = b"symmetric control payload"
    blob = kms.encrypt(KeyId=key_id, Plaintext=plain)["CiphertextBlob"]
    back = kms.decrypt(CiphertextBlob=blob)
    assert (back["Plaintext"], back["KeyId"]) == (plain, meta["Arn"]), (
        f"control round trip returned {back['Plaintext']!r} under key shape {back['KeyId'][:12]!r}"
    )

    got = _refusal(lambda: attempt(Origin="AWS_CLOUDHSM"))
    want = ("ValidationException", "Please specify Custom Key Store ID")
    assert got == want, f"AWS_CLOUDHSM with no CustomKeyStoreId: expected {want!r}, got {got!r}"

    got = _refusal(lambda: attempt(
        Origin="AWS_CLOUDHSM", CustomKeyStoreId=_ABSENT_STORE,
        KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC",
    ))
    want = ("ValidationException", "KeySpec HMAC_256 is not supported for Origin AWS_CLOUDHSM")
    assert got == want, f"AWS_CLOUDHSM with HMAC_256: expected {want!r}, got {got!r}"

    got = _refusal(lambda: attempt(Origin="AWS_CLOUDHSM", CustomKeyStoreId=_ABSENT_STORE))
    want = ("CustomKeyStoreNotFoundException", "")
    assert got == want, f"AWS_CLOUDHSM with an unknown store: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
