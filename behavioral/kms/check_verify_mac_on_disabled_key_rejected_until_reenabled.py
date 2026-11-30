"""verify-mac-on-disabled-key-rejected-until-reenabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-mac-on-disabled-key-rejected-until-reenabled"
GROUP = "key-state"
SERVICES = ["kms"]

_MESSAGE = b"ledger entry 4417: settle 12.50"
_ALG = "HMAC_SHA_256"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what, budget_s=60.0):
    """Re-read until ``done(value)`` holds, for state KMS applies with eventual consistency."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(1)


def _schedule_deletion(kms, key_id):
    def undo():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """VerifyMac on a disabled HMAC key is refused with DisabledException, and once the key is enabled
    again the MAC made before disabling verifies and GenerateMac reproduces it byte for byte.
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-macdis-")
    meta = kms.create_key(
        Description=name, KeyUsage="GENERATE_VERIFY_MAC", KeySpec="HMAC_256",
        Tags=[{"TagKey": "sim2real", "TagValue": name}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(_schedule_deletion(kms, key_id))

    mac = kms.generate_mac(KeyId=key_id, Message=_MESSAGE, MacAlgorithm=_ALG)["Mac"]
    assert len(mac) == 32, f"an HMAC_SHA_256 tag is 32 bytes, got {len(mac)}"

    def verify():
        return kms.verify_mac(KeyId=key_id, Message=_MESSAGE, MacAlgorithm=_ALG, Mac=mac)

    before = verify()
    assert before["MacValid"] is True, f"the fresh MAC did not verify on the enabled key: {before!r}"

    kms.disable_key(KeyId=key_id)
    state = _until(
        lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"],
        lambda m: m["KeyState"] == "Disabled", "KeyState Disabled",
    )
    assert state["Enabled"] is False, f"a Disabled key still reports Enabled={state['Enabled']!r}"

    def outcome():
        try:
            return ("accepted", verify()["MacValid"])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")

    code, message = _until(outcome, lambda r: r[0] != "accepted", "VerifyMac refusal")
    assert code == "DisabledException", (
        f"VerifyMac on the disabled key answered {code!r}: {message!r}"
    )
    assert message.startswith("arn:") and message.endswith(f":key/{key_id} is disabled."), (
        f"the VerifyMac refusal does not name the disabled key ARN: {message!r}"
    )
    code, message = _refusal(
        lambda: kms.generate_mac(KeyId=key_id, Message=_MESSAGE, MacAlgorithm=_ALG)
    )
    assert code == "DisabledException", (
        f"GenerateMac on the disabled key answered {code!r}: {message!r},"
        " so a MAC may have been produced"
    )
    assert message.startswith("arn:") and message.endswith(f":key/{key_id} is disabled."), (
        f"the GenerateMac refusal does not name the disabled key ARN: {message!r}"
    )

    kms.enable_key(KeyId=key_id)
    _until(
        lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled", "KeyState Enabled",
    )

    def verifies():
        try:
            return verify()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DisabledException":
                return None
            raise

    after = _until(verifies, lambda r: r is not None, "VerifyMac after EnableKey")
    assert after["MacValid"] is True, f"the pre-disable MAC no longer verifies: {after!r}"
    again = kms.generate_mac(KeyId=key_id, Message=_MESSAGE, MacAlgorithm=_ALG)["Mac"]
    assert again == mac, "re-enabling changed the key material: the same message gave a different MAC"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
