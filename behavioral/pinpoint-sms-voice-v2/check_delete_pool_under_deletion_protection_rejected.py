"""delete-pool-under-deletion-protection-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-pool-under-deletion-protection-rejected"
GROUP = "deletion-protection"
SERVICES = ["pinpoint-sms-voice-v2"]

_POOL_ID = re.compile(r"^pool-[0-9a-f]{32}$")
_NUMBER_ID = re.compile(r"^phone-[0-9a-f]{32}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _is_conflict(refusal: tuple[str, str], reason: str, resource_type: str) -> bool:
    """A ConflictException whose message follows AWS's template, the resource id masked."""
    code, message = refusal
    head = f'Conflict Occurred - Reason="{reason}" ResourceType="{resource_type}" ResourceId="'
    return code == "ConflictException" and message.startswith(head) and message.endswith('"')


def _poll(ctx, read, ok, what: str):
    """Re-read until ``ok(value)``; reads are 2 s apart and bounded by the check's time left."""
    deadline = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _pool_missing(client, pool_id: str) -> bool:
    try:
        client.describe_pools(PoolIds=[pool_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_pool(ctx, client, pool_id: str) -> None:
    """Turn protection off, delete the pool and wait until a read no longer finds it."""
    client.update_pool(PoolId=pool_id, DeletionProtectionEnabled=False)
    client.delete_pool(PoolId=pool_id)
    _poll(ctx, lambda: _pool_missing(client, pool_id), bool, f"pool {pool_id} to disappear")


def _phone(client, number_id: str) -> dict:
    return client.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]


def _release(ctx, client, number_id: str, released: dict) -> None:
    """A number still held by a pool cannot be released, so wait for it to leave first."""
    if released.get(number_id):
        return
    _poll(ctx, lambda: _phone(client, number_id).get("PoolId"), lambda p: p is None,
          f"number {number_id} to leave its pool")
    client.release_phone_number(PhoneNumberId=number_id)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A protected pool keeps its number: DeletePool on the pool and ReleasePhoneNumber on the
    number are both refused and the number stays in the pool; only once protection is lifted and
    the pool is gone does the number report no pool, and then it can be released.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/phone-pool-deletion-protection.html
    """
    client = ctx.client("pinpoint-sms-voice-v2")
    label = ctx.unique_name("sim2real-behav-guard-")
    released: dict[str, bool] = {}

    number = client.request_phone_number(
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        NumberCapabilities=["SMS"],
        NumberType="SIMULATOR",
        DeletionProtectionEnabled=False,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    number_id = number["PhoneNumberId"]
    ctx.on_cleanup(
        _teardown(lambda nid=number_id: _release(ctx, client, nid, released),
                  "ResourceNotFoundException")
    )
    assert _NUMBER_ID.match(number_id), f"PhoneNumberId has an unexpected shape: {number_id!r}"
    _poll(ctx, lambda: _phone(client, number_id)["Status"], lambda s: s == "ACTIVE",
          "the simulator number to become ACTIVE")

    pool = client.create_pool(
        OriginationIdentity=number_id,
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=True,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    pool_id = pool["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _remove_pool(ctx, client, pid), "ResourceNotFoundException")
    )
    assert _POOL_ID.match(pool_id), f"PoolId has an unexpected shape: {pool_id!r}"
    _poll(ctx, lambda: client.describe_pools(PoolIds=[pool_id])["Pools"][0],
          lambda p: p["Status"] == "ACTIVE", "the pool to become ACTIVE")
    _poll(ctx, lambda: _phone(client, number_id).get("PoolId"), lambda p: p == pool_id,
          "the number to report its pool")

    held = _refusal(lambda: client.release_phone_number(PhoneNumberId=number_id))
    assert _is_conflict(held, "PHONE_NUMBER_ASSOCIATED_TO_POOL", "phone-number"), (
        f"ReleasePhoneNumber on a pooled number gave {held!r}"
    )

    protected = _refusal(lambda: client.delete_pool(PoolId=pool_id))
    assert _is_conflict(protected, "DELETION_PROTECTION_ENABLED", "pool"), (
        f"DeletePool on a protected pool gave {protected!r}"
    )

    kept_pool = client.describe_pools(PoolIds=[pool_id])["Pools"][0]
    assert (kept_pool["Status"], kept_pool["DeletionProtectionEnabled"]) == ("ACTIVE", True), (
        f"the refused DeletePool must leave the pool ACTIVE and protected, read {kept_pool!r}"
    )
    kept = _phone(client, number_id)
    assert (kept.get("PoolId"), kept["Status"]) == (pool_id, "ACTIVE"), (
        f"the refused calls must leave the number ACTIVE in its pool, read {kept!r}"
    )
    again = _refusal(lambda: client.release_phone_number(PhoneNumberId=number_id))
    assert _is_conflict(again, "PHONE_NUMBER_ASSOCIATED_TO_POOL", "phone-number"), (
        f"ReleasePhoneNumber after the refused DeletePool gave {again!r}"
    )

    client.update_pool(PoolId=pool_id, DeletionProtectionEnabled=False)
    deleted = client.delete_pool(PoolId=pool_id)
    assert deleted["PoolId"] == pool_id, f"DeletePool answered for another pool: {deleted['PoolId']!r}"
    _poll(ctx, lambda: _pool_missing(client, pool_id), bool, "the unprotected pool to be deleted")
    freed = _poll(ctx, lambda: _phone(client, number_id), lambda n: "PoolId" not in n,
                  "the number to leave the deleted pool")
    assert freed["Status"] == "ACTIVE", f"the freed number should stay ACTIVE, read {freed!r}"

    out = client.release_phone_number(PhoneNumberId=number_id)
    released[number_id] = True
    assert (out["PhoneNumberId"], out["Status"]) == (number_id, "DELETED"), (
        f"ReleasePhoneNumber on the freed number answered {out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
