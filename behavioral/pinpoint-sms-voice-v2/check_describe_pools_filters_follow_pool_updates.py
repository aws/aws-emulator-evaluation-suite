"""describe-pools-filters-follow-pool-updates."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-pools-filters-follow-pool-updates"
GROUP = "pool-filters"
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


def _until(ctx, read, ok, what: str):
    """Repeat ``read()`` every 2 s until ``ok`` holds, within the check's remaining time."""
    deadline = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no luck waiting for {what}; last read {value!r}")
        time.sleep(2)


def _filtered_ids(client, filters: dict[str, list[str]]) -> set[str]:
    """Every PoolId DescribePools returns for ``filters``, across all pages."""
    spec = [{"Name": name, "Values": values} for name, values in filters.items()]
    pages = client.get_paginator("describe_pools").paginate(Filters=spec)
    return {p["PoolId"] for page in pages for p in page["Pools"]}


def _drop_pool(ctx, client, pool_id: str) -> None:
    client.update_pool(PoolId=pool_id, DeletionProtectionEnabled=False)
    client.delete_pool(PoolId=pool_id)

    def absent() -> bool:
        try:
            client.describe_pools(PoolIds=[pool_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(ctx, absent, bool, f"pool {pool_id} to be deleted")


def _line(client, number_id: str) -> dict:
    return client.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]


def _free_number(ctx, client, number_id: str) -> None:
    """Release the number after its pool has let go of it."""
    _until(ctx, lambda: "PoolId" in _line(client, number_id), lambda pooled: not pooled,
           f"number {number_id} to be out of its pool")
    client.release_phone_number(PhoneNumberId=number_id)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribePools filters select a pool by its current settings: turning deletion protection
    on moves the pool from the false filter to the true one, and message-type filters agree.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_DescribePools.html
    """
    client = ctx.client("pinpoint-sms-voice-v2")
    label = ctx.unique_name("sim2real-behav-filter-")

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
        _teardown(lambda nid=number_id: _free_number(ctx, client, nid), "ResourceNotFoundException")
    )
    assert _NUMBER_ID.match(number_id), f"PhoneNumberId is not shaped like one: {number_id!r}"
    _until(ctx, lambda: _line(client, number_id)["Status"], lambda s: s == "ACTIVE",
           "the simulator number to become ACTIVE")

    created = client.create_pool(
        OriginationIdentity=number_id,
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    pool_id = created["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _drop_pool(ctx, client, pid), "ResourceNotFoundException")
    )
    assert _POOL_ID.match(pool_id), f"PoolId is not shaped like one: {pool_id!r}"

    unprotected = {"deletion-protection-enabled": ["false"]}
    protected = {"deletion-protection-enabled": ["true"]}
    _until(ctx, lambda: _filtered_ids(client, unprotected), lambda ids: pool_id in ids,
           "the new pool to match deletion-protection-enabled=false")
    assert pool_id not in _filtered_ids(client, protected), (
        "an unprotected pool must not match deletion-protection-enabled=true"
    )
    assert pool_id in _filtered_ids(client, {"message-type": ["TRANSACTIONAL"]}), (
        "a TRANSACTIONAL pool must match message-type=TRANSACTIONAL"
    )
    assert pool_id not in _filtered_ids(client, {"message-type": ["PROMOTIONAL"]}), (
        "a TRANSACTIONAL pool must not match message-type=PROMOTIONAL"
    )

    updated = client.update_pool(PoolId=pool_id, DeletionProtectionEnabled=True)
    assert updated["DeletionProtectionEnabled"] is True, f"UpdatePool echoed {updated!r}"
    _until(ctx, lambda: _filtered_ids(client, protected), lambda ids: pool_id in ids,
           "the protected pool to match deletion-protection-enabled=true")
    _until(ctx, lambda: _filtered_ids(client, unprotected), lambda ids: pool_id not in ids,
           "the protected pool to leave deletion-protection-enabled=false")
    assert pool_id in _filtered_ids(client, {"message-type": ["TRANSACTIONAL"]}), (
        "the protected TRANSACTIONAL pool must still match message-type=TRANSACTIONAL"
    )
    assert pool_id not in _filtered_ids(client, {"message-type": ["PROMOTIONAL"]}), (
        "the protected TRANSACTIONAL pool must still not match message-type=PROMOTIONAL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
