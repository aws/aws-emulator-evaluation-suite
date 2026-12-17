"""create-domain-with-a-key-pending-deletion-rejected-until-cancelled."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-a-key-pending-deletion-rejected-until-cancelled"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]
# Attempts at the restored CreateDomain; the refusal is tolerated only while the re-enabled key's
# state propagates from KMS to CodeArtifact, and any other answer fails at once.
_RESTORE_ATTEMPTS = 8
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _gone_ok(undo, *missing: str):
    """Wrap ``undo`` for cleanup: only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _answer(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails loudly."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _schedule_removal(kms, key_id: str) -> None:
    """Schedule the key's deletion at 7 days; an already-pending key is accepted once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _check_key_shape(ctx, meta: dict) -> None:
    """The created key's id is a UUID and its ARN names this account, Region and that id."""
    assert re.fullmatch(_UUID, meta["KeyId"]), (
        f"CreateKey gave a KeyId of {len(meta['KeyId'])} chars, not a UUID"
    )
    arn = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{_UUID}"
    assert re.fullmatch(arn, meta["Arn"]) and meta["Arn"].endswith(meta["KeyId"]), (
        "CreateKey gave an Arn not of the form arn:<partition>:kms:<region>:<account>:key/<KeyId>"
    )


def _remove_domain(ca, domain: str, budget_s: float = 90.0) -> None:
    """Delete the domain and read DescribeDomain until it reports the domain missing."""
    _gone_ok(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()
    stop = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"domain {domain} still answers DescribeDomain after {budget_s}s")
        time.sleep(2)


def _key_state(kms, key_id: str, want: str, budget_s: float = 30.0) -> str:
    """Read the key's state until it is ``want`` or the budget ends; KMS state reads lag a change."""
    stop = time.monotonic() + budget_s
    while True:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == want or time.monotonic() > stop:
            return state
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a customer key that is pending deletion with ValidationException and
    creates nothing; once the deletion is cancelled and the key enabled, the same call succeeds.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys-scheduling-key-deletion.html
    """
    ca = ctx.client("codeartifact")
    kms = ctx.client("kms")
    domain = ctx.unique_name("sim2real-xsvc-pend-").lower()

    meta = kms.create_key(
        Description="sim2real-xsvc key scheduled for deletion before a domain names it",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda: _schedule_removal(kms, key_id))
    _check_key_shape(ctx, meta)

    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    state = _key_state(kms, key_id, "PendingDeletion")
    assert state == "PendingDeletion", f"ScheduleKeyDeletion left the key {state!r}"

    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    refusal = ("ValidationException", "KMS key is invalid or lacks permission to create grants.")
    got = _answer(lambda: ca.create_domain(
        domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]))
    assert got == refusal, f"CreateDomain on a key pending deletion answered {got!r}"
    missing = _answer(lambda: ca.describe_domain(domain=domain))
    assert missing == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"DescribeDomain after the refusal answered {missing!r}"

    kms.cancel_key_deletion(KeyId=key_id)
    state = _key_state(kms, key_id, "Disabled")
    assert state == "Disabled", f"CancelKeyDeletion left the key {state!r}, expected Disabled"
    kms.enable_key(KeyId=key_id)
    state = _key_state(kms, key_id, "Enabled")
    assert state == "Enabled", f"EnableKey left the key {state!r}"

    # The key's new state reaches CodeArtifact's grant path a moment after KMS reports it.
    made = None
    for attempt in range(_RESTORE_ATTEMPTS):
        try:
            made = ca.create_domain(
                domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
            )["domain"]
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != refusal or attempt == _RESTORE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert made is not None, "CreateDomain never answered after the key was restored"
    assert (made["name"], made["status"], made["encryptionKey"]) == (domain, "Active", key_arn), (
        f"the restored CreateDomain gave {(made['name'], made['status'], made['encryptionKey'])!r}"
    )
    read = ca.describe_domain(domain=domain)["domain"]["encryptionKey"]
    assert read == key_arn, f"DescribeDomain reports encryptionKey {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
