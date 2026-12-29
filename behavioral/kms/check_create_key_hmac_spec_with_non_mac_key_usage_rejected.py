"""create-key-hmac-spec-with-non-mac-key-usage-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-hmac-spec-with-non-mac-key-usage-rejected"
GROUP = "key-spec"
SERVICES = ["kms"]

_TAG = [{"TagKey": "sim2real", "TagValue": "hmac-usage"}]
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
    """An HMAC key spec is accepted only with KeyUsage GENERATE_VERIFY_MAC; ENCRYPT_DECRYPT and
    SIGN_VERIFY are refused with ValidationException, while the MAC key computes and verifies tags.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/hmac-create-key.html
    """
    kms = ctx.client("kms")
    stray: list[str] = []

    def remove_stray() -> None:
        for kid in stray:
            _schedule_removal(kms, kid)()

    ctx.on_cleanup(remove_stray)

    def attempt(usage):
        answer = kms.create_key(
            KeySpec="HMAC_256", KeyUsage=usage,
            Description=ctx.unique_name("sim2real-hmac-usage-"), Tags=_TAG,
        )
        stray.append(answer["KeyMetadata"]["KeyId"])
        return answer

    made = kms.create_key(
        KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC",
        Description=ctx.unique_name("sim2real-hmac-usage-"), Tags=_TAG,
    )
    key_id = made["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_schedule_removal(kms, key_id))
    meta = made["KeyMetadata"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a UUID"
    assert re.fullmatch(rf"arn:[^:]+:kms:{ctx.region}:{ctx.account}:key/{key_id}", meta["Arn"]), (
        f"CreateKey returned Arn {meta["Arn"]!r} for key {key_id!r}"
    )
    assert (meta["KeySpec"], meta["KeyUsage"]) == ("HMAC_256", "GENERATE_VERIFY_MAC"), (
        f"control key came back as {(meta['KeySpec'], meta['KeyUsage'])!r}"
    )
    assert meta.get("MacAlgorithms") == ["HMAC_SHA_256"], (
        f"HMAC_256 key lists MacAlgorithms {meta.get('MacAlgorithms')!r}, expected ['HMAC_SHA_256']"
    )

    message = b"payload authenticated by the control key"
    mac = kms.generate_mac(KeyId=key_id, Message=message, MacAlgorithm="HMAC_SHA_256")["Mac"]
    assert len(mac) == 32, f"an HMAC_SHA_256 tag is 32 bytes, got {len(mac)}"
    ok = kms.verify_mac(KeyId=key_id, Message=message, MacAlgorithm="HMAC_SHA_256", Mac=mac)
    assert ok["MacValid"] is True, f"VerifyMac on the control key's own tag answered {ok!r}"

    for usage in ("ENCRYPT_DECRYPT", "SIGN_VERIFY"):
        got = _refusal(lambda u=usage: attempt(u))
        want = ("ValidationException", f"KeyUsage {usage} is not compatible with KeySpec HMAC_256")
        assert got == want, f"CreateKey HMAC_256 with KeyUsage {usage}: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
