"""create-memory-asymmetric-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-memory-asymmetric-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion that tolerates only a key already pending deletion.

    Its invalid-state refusal counts as done only for a key DescribeKey reads as pending
    deletion; any other state, or a failed read, raises the refusal.
    """
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc from None
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _memory_ids_named(control, name: str) -> list[str]:
    """Ids of every listed memory whose id carries ``name`` as its prefix."""
    found: list[str] = []
    for page in control.get_paginator("list_memories").paginate():
        found.extend(m["id"] for m in page["memories"] if m["id"].startswith(f"{name}-"))
    return found


_STALE_KEY = "The encryption key is disabled, pending deletion, or does not exist."


def _memory(control, memory_id: str) -> dict | None:
    """The memory, ``{"status": "GONE"}`` once not found, or None while the service still holds
    the key's earlier disabled state."""
    try:
        return control.get_memory(memoryId=memory_id)["memory"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ResourceNotFoundException":
            return {"status": "GONE"}
        if err["Code"] == "ValidationException" and err.get("Message") == _STALE_KEY:
            return None
        raise


def _status(control, memory_id: str) -> str | None:
    memory = _memory(control, memory_id)
    return None if memory is None else memory["status"]


def _drop_memory(control, memory_id: str, *, budget_s: float = 420.0) -> None:
    """DeleteMemory once the memory is settled, then read until not found, so the key outlives it."""
    deadline = time.monotonic() + budget_s
    status = _status(control, memory_id)
    while status in (None, "CREATING"):
        if time.monotonic() > deadline:
            raise AssertionError(f"memory unsettled ({status!r}) before its delete")
        time.sleep(2)
        status = _status(control, memory_id)
    if status == "GONE":
        return
    control.delete_memory(memoryId=memory_id)
    while _status(control, memory_id) != "GONE":
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted memory still readable after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMemory refuses an asymmetric signing key as its encryption key and leaves no memory,
    while the same request naming a symmetric key is accepted and reports that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/storage-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")

    def own_key(**spec) -> str:
        meta = kms.create_key(Description="sim2real memory encryption key candidate",
                              Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec)["KeyMetadata"]
        ctx.on_cleanup(_teardown(
            lambda kid=meta["KeyId"]:
                _schedule_key_deletion_checked(kms, KeyId=kid, PendingWindowInDays=7),
            "NotFoundException",
        ))
        return meta["Arn"]

    signing_arn = own_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")
    symmetric_arn = own_key()
    name = ctx.unique_name("sim2real_xsvc_ak").replace("-", "_")[:48]

    def create(key_arn: str):
        return control.create_memory(name=name, eventExpiryDuration=7, encryptionKeyArn=key_arn,
                                     tags={"sim2real": CHECK})

    refused = _refusal(lambda: create(signing_arn))
    # The memory's grant asks for data-key operations a signing key cannot allow.
    assert refused == (
        "ValidationException",
        f"Validation failed during CreateMemory: Provided encryption key {signing_arn} "
        "is missing required kms:CreateGrant permission.",
    ), f"CreateMemory under the signing key gave {refused[0]!r}: {refused[1][:160]!r}"
    stray = _memory_ids_named(control, name)
    for memory_id in stray:
        ctx.on_cleanup(_teardown(lambda mid=memory_id: _drop_memory(control, mid),
                                 "ResourceNotFoundException"))
    assert stray == [], f"the refused create left {len(stray)} memory(ies) listed"
    signing_grants = kms.list_grants(KeyId=signing_arn)["Grants"]
    assert signing_grants == [], f"the refused create left {len(signing_grants)} grant(s)"

    memory_id = create(symmetric_arn)["memory"]["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_memory(control, memory_id),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 300.0
    status = _status(control, memory_id)
    while status in (None, "CREATING"):
        if time.monotonic() > deadline:
            raise AssertionError(f"memory unsettled ({status!r}) after 300s")
        time.sleep(2)
        status = _status(control, memory_id)
    assert status == "ACTIVE", f"memory under the symmetric key settled {status!r}"
    memory = _memory(control, memory_id)
    while memory is None and time.monotonic() < deadline:
        time.sleep(2)
        memory = _memory(control, memory_id)
    assert memory is not None, "GetMemory kept reporting the key unusable after the create"
    assert memory.get("encryptionKeyArn") == symmetric_arn, (
        "accepted memory does not report the symmetric key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
