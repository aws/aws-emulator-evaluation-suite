"""create-pool-same-client-token-returns-the-first-pool."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pool-same-client-token-returns-the-first-pool"
GROUP = "phone-pools"
SERVICES = ["pinpoint-sms-voice-v2"]

_POOL_ID = re.compile(r"^pool-[0-9a-f]{32}$")
_NUMBER_ID = re.compile(r"^phone-[0-9a-f]{32}$")


def _ignore_missing(undo):
    """A cleanup that tolerates only ResourceNotFoundException; any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _until(ctx, read, ok, label: str, cap_s: float = 180.0):
    """Poll ``read`` until ``ok`` holds for its value, within the check's remaining time."""
    stop = time.monotonic() + cap_s
    remaining = ctx.time_left()
    if remaining is not None:
        stop = min(stop, time.monotonic() + max(5.0, remaining - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached before the poll deadline, last value {value!r}")
        time.sleep(2)


def _delete_pool_and_wait(ctx, sms, pool_id: str) -> None:
    sms.delete_pool(PoolId=pool_id)

    def missing() -> bool:
        try:
            sms.describe_pools(PoolIds=[pool_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(ctx, missing, bool, f"pool {pool_id} gone")


def _release_when_unpooled(ctx, sms, phone_id: str) -> None:
    # A deleted pool lets go of its number a little after DescribePools stops finding it.
    _until(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0],
        lambda n: "PoolId" not in n, f"number {phone_id} out of every pool",
    )
    sms.release_phone_number(PhoneNumberId=phone_id)


def _pools_tagged(sms, value: str) -> list[str]:
    """Ids of every pool in the account carrying ``run=<value>``."""
    found = []
    for page in sms.get_paginator("describe_pools").paginate():
        for pool in page["Pools"]:
            pool_tags = sms.list_tags_for_resource(ResourceArn=pool["PoolArn"])["Tags"]
            if {"Key": "run", "Value": value} in pool_tags:
                found.append(pool["PoolId"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreatePool with the same client token and parameters returns the first pool's
    id, ARN and creation time and leaves exactly one pool holding the number.
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    marker = ctx.unique_name("sim2real-idem-")
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "run", "Value": marker}]

    phone = sms.request_phone_number(
        IsoCountryCode="US", MessageType="TRANSACTIONAL", NumberCapabilities=["SMS"],
        NumberType="SIMULATOR", DeletionProtectionEnabled=False, Tags=labels,
    )
    phone_id = phone["PhoneNumberId"]
    ctx.on_cleanup(_ignore_missing(lambda: _release_when_unpooled(ctx, sms, phone_id)))
    assert _NUMBER_ID.match(phone_id), f"PhoneNumberId has an unexpected shape: {phone_id!r}"
    _until(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0]["Status"],
        lambda s: s == "ACTIVE", f"number {phone_id} ACTIVE",
    )

    request = {
        "OriginationIdentity": phone_id, "IsoCountryCode": "US", "MessageType": "TRANSACTIONAL",
        "DeletionProtectionEnabled": False, "Tags": labels,
        "ClientToken": ctx.unique_name("sim2real-token-"),
    }
    first = sms.create_pool(**request)
    pool_id = first["PoolId"]
    ctx.on_cleanup(_ignore_missing(lambda: _delete_pool_and_wait(ctx, sms, pool_id)))
    assert _POOL_ID.match(pool_id), f"PoolId has an unexpected shape: {pool_id!r}"

    second = sms.create_pool(**request)
    if second["PoolId"] != pool_id:
        stray = second["PoolId"]
        ctx.on_cleanup(_ignore_missing(lambda: _delete_pool_and_wait(ctx, sms, stray)))
    same = {k: (first[k], second[k]) for k in ("PoolId", "PoolArn", "CreatedTimestamp", "MessageType")}
    differing = {k: v for k, v in same.items() if v[0] != v[1]}
    assert not differing, f"the replayed create answered differently: {differing!r}"

    _until(
        ctx, lambda: sms.describe_pools(PoolIds=[pool_id])["Pools"][0]["Status"],
        lambda s: s == "ACTIVE", f"pool {pool_id} ACTIVE",
    )
    tagged = _pools_tagged(sms, marker)
    assert tagged == [pool_id], f"pools carrying this run's tag: {tagged!r}, expected only {pool_id!r}"
    holder = sms.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0].get("PoolId")
    assert holder == pool_id, f"the number names pool {holder!r}, expected {pool_id!r}"
    members = [
        o["OriginationIdentity"]
        for page in sms.get_paginator("list_pool_origination_identities").paginate(PoolId=pool_id)
        for o in page["OriginationIdentities"]
    ]
    assert members == [phone_id], f"the pool's origination identities after the replay: {members!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
