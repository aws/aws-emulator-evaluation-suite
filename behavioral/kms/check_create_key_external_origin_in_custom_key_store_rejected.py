"""create-key-external-origin-in-custom-key-store-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-external-origin-in-custom-key-store-rejected"
GROUP = "key-origin"
SERVICES = ["kms"]

_TAG = [{"TagKey": "sim2real", "TagValue": "external-origin-store"}]
# A well-formed custom key store id; the origin rule is enforced before any store lookup.
_STORE_ID = "cks-0000000000000000b"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key for imported material (Origin EXTERNAL) cannot live in a custom key store: naming a
    CustomKeyStoreId with EXTERNAL or AWS_KMS is refused, while EXTERNAL alone awaits an import.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html
    """
    kms = ctx.client("kms")
    stray: list[str] = []

    def remove_stray() -> None:
        for kid in stray:
            _schedule_removal(kms, kid)()

    ctx.on_cleanup(remove_stray)

    def attempt(origin):
        answer = kms.create_key(
            Origin=origin, CustomKeyStoreId=_STORE_ID,
            Description=ctx.unique_name("sim2real-ext-store-"), Tags=_TAG,
        )
        stray.append(answer["KeyMetadata"]["KeyId"])
        return answer

    control = kms.create_key(
        Origin="EXTERNAL", Description=ctx.unique_name("sim2real-ext-store-"), Tags=_TAG
    )
    key_id = control["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_schedule_removal(kms, key_id))
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a UUID"
    assert re.fullmatch(rf"arn:[^:]+:kms:{ctx.region}:{ctx.account}:key/{key_id}", meta["Arn"]), (
        f"CreateKey returned Arn {meta["Arn"]!r} for key {key_id!r}"
    )
    assert (meta["Origin"], meta["KeyState"], meta["Enabled"]) == ("EXTERNAL", "PendingImport", False), (
        f"EXTERNAL control key reads {(meta['Origin'], meta['KeyState'], meta['Enabled'])!r}"
    )
    params = kms.get_parameters_for_import(
        KeyId=key_id, WrappingAlgorithm="RSAES_OAEP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    assert params["KeyId"] == meta["Arn"], (
        f"GetParametersForImport answered for {params['KeyId']!r}, expected {meta['Arn']!r}"
    )
    assert 1 <= len(params["ImportToken"]) <= 6144, (
        f"an ImportToken is 1 to 6144 bytes, got {len(params['ImportToken'])}"
    )
    assert 256 < len(params["PublicKey"]) <= 4096, (
        f"an RSA_2048 wrapping key in DER is 257 to 4096 bytes, got {len(params['PublicKey'])}"
    )

    want = (
        "ValidationException",
        "If you specify a CustomKeyStoreId, the value of Origin must be AWS_CLOUDHSM or "
        "EXTERNAL_KEY_STORE",
    )
    for origin in ("EXTERNAL", "AWS_KMS"):
        got = _refusal(lambda o=origin: attempt(o))
        assert got == want, f"Origin {origin} with a CustomKeyStoreId: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
