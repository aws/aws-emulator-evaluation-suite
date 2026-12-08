"""deleted-pool-frees-its-number-for-a-new-pool."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-pool-frees-its-number-for-a-new-pool"
GROUP = "pool-membership"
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


def _number_held(refusal: tuple[str, str]) -> bool:
    """True for the conflict naming a number already in a pool; the number's id is masked."""
    code, message = refusal
    lead = (
        'Conflict Occurred - Reason="PHONE_NUMBER_ASSOCIATED_TO_POOL" '
        'ResourceType="phone-number" ResourceId="'
    )
    return code == "ConflictException" and message.startswith(lead) and message.endswith('"')


def _refused_pool(ctx, client, number_id: str, label: str) -> tuple[str, str]:
    """The (code, message) a CreatePool on ``number_id`` is refused with.

    A success registers the stray pool's delete and raises, naming the pool it made.
    """
    try:
        made = client.create_pool(
            OriginationIdentity=number_id,
            IsoCountryCode="US",
            MessageType="TRANSACTIONAL",
            Tags=[{"Key": "sim2real", "Value": label}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    stray = made["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=stray: _delete_pool(ctx, client, pid), "ResourceNotFoundException")
    )
    raise AssertionError(f"expected CreatePool to be refused, but it made pool {made['PoolId']!r}")


def _wait(ctx, read, done, what: str):
    """Poll ``read()`` until ``done(value)``, at most 2 s apart, inside the check's budget."""
    deadline = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _pool_gone(client, pool_id: str) -> bool:
    try:
        client.describe_pools(PoolIds=[pool_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_pool(ctx, client, pool_id: str) -> None:
    client.delete_pool(PoolId=pool_id)
    _wait(ctx, lambda: _pool_gone(client, pool_id), bool, f"pool {pool_id} to be gone")


def _number(client, number_id: str) -> dict:
    return client.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]


def _release_number(ctx, client, number_id: str) -> None:
    """Release the number once no pool holds it; a number still in a pool cannot be released."""
    _wait(ctx, lambda: "PoolId" in _number(client, number_id), lambda held: not held,
          f"number {number_id} to leave every pool")
    client.release_phone_number(PhoneNumberId=number_id)


def _create_pool(ctx, client, number_id: str, label: str) -> str:
    pool = client.create_pool(
        OriginationIdentity=number_id,
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    pool_id = pool["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _delete_pool(ctx, client, pid), "ResourceNotFoundException")
    )
    assert _POOL_ID.match(pool_id), f"CreatePool returned a PoolId of unexpected shape: {pool_id!r}"
    _wait(
        ctx,
        lambda: client.describe_pools(PoolIds=[pool_id])["Pools"][0]["Status"],
        lambda s: s == "ACTIVE",
        "the pool to become ACTIVE",
    )
    return pool_id


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A number in a pool reports that pool and cannot found a second one; deleting the pool
    leaves the number in the account with no pool, and the same number then founds a new pool.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/phone-pool-delete.html
    """
    client = ctx.client("pinpoint-sms-voice-v2")
    label = ctx.unique_name("sim2real-behav-pool-")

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
        _teardown(
            lambda nid=number_id: _release_number(ctx, client, nid),
            "ResourceNotFoundException",
        )
    )
    assert _NUMBER_ID.match(number_id), f"unexpected PhoneNumberId shape: {number_id!r}"
    _wait(ctx, lambda: _number(client, number_id)["Status"], lambda s: s == "ACTIVE",
          "the simulator number to become ACTIVE")

    first = _create_pool(ctx, client, number_id, label)
    held = _wait(ctx, lambda: _number(client, number_id), lambda n: n.get("PoolId") == first,
                 "the number to report its pool")
    assert held["Status"] == "ACTIVE", f"a pooled number should stay ACTIVE, got {held['Status']!r}"

    refused = _refused_pool(ctx, client, number_id, label)
    assert _number_held(refused), f"a second CreatePool on a pooled number gave {refused!r}"
    still = _number(client, number_id)
    assert still.get("PoolId") == first, (
        f"the refused CreatePool must leave the number in its pool; it now reports {still!r}"
    )

    _delete_pool(ctx, client, first)
    freed = _wait(ctx, lambda: _number(client, number_id), lambda n: "PoolId" not in n,
                  "the number to leave the deleted pool")
    assert freed["Status"] == "ACTIVE", (
        f"the number should remain ACTIVE in the account after its pool is deleted, got {freed!r}"
    )

    second = _create_pool(ctx, client, number_id, label)
    assert second != first, "a new pool must get a new PoolId, not the deleted pool's"
    _wait(ctx, lambda: _number(client, number_id), lambda n: n.get("PoolId") == second,
          "the number to report its new pool")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
