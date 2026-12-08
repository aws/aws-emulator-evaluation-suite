"""create-pool-settings-read-back-through-describe-pools."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pool-settings-read-back-through-describe-pools"
GROUP = "phone-pools"
SERVICES = ["pinpoint-sms-voice-v2"]

_NUMBER_ID = re.compile(r"^phone-[0-9a-f]{32}$")
_POOL_ID = re.compile(r"^pool-[0-9a-f]{32}$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _gone_ok(undo):
    """Run ``undo``; only ResourceNotFoundException means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float = 180.0):
    """Re-read until ``done(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + cap_s
    left = ctx.time_left()
    if left is not None:
        end = min(end, time.monotonic() + max(5.0, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached before the poll deadline; last read {value!r}")
        time.sleep(2)


def _pool_absent(sms, pool_id: str) -> bool:
    try:
        sms.describe_pools(PoolIds=[pool_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_pool(ctx, sms, pool_id: str) -> None:
    sms.delete_pool(PoolId=pool_id)
    _wait_for(ctx, lambda: _pool_absent(sms, pool_id), bool, f"pool {pool_id} deleted")


def _release_number(ctx, sms, number_id: str) -> None:
    # The number is released only once no pool still holds it.
    _wait_for(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0],
        lambda n: "PoolId" not in n, f"number {number_id} free of its pool",
    )
    sms.release_phone_number(PhoneNumberId=number_id)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool reads back through DescribePools with the message type, deletion protection and tags
    its create set, carries the opt-out and two-way settings its number reads, inherits a keyword
    set on the number, and owns the number until deleted.
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    run_tag = ctx.unique_name("sim2real-pool-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "run", "Value": run_tag}]

    number = sms.request_phone_number(
        IsoCountryCode="US", MessageType="TRANSACTIONAL", NumberCapabilities=["SMS"],
        NumberType="SIMULATOR", DeletionProtectionEnabled=False, Tags=tag_list,
    )
    number_id = number["PhoneNumberId"]
    ctx.on_cleanup(_gone_ok(lambda: _release_number(ctx, sms, number_id)))
    assert _NUMBER_ID.match(number_id), f"PhoneNumberId has an unexpected shape: {number_id!r}"
    assert number["NumberType"] == "SIMULATOR", f"requested number type {number['NumberType']!r}"

    _wait_for(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0],
        lambda n: n["Status"] == "ACTIVE", f"number {number_id} ACTIVE",
    )
    keyword = "INFO" + run_tag[-8:].upper()
    reply = "Order updates from this number."
    sms.put_keyword(
        OriginationIdentity=number_id, Keyword=keyword, KeywordMessage=reply,
        KeywordAction="AUTOMATIC_RESPONSE",
    )
    held = sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]

    created = sms.create_pool(
        OriginationIdentity=number_id, IsoCountryCode="US", MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False, Tags=tag_list, ClientToken=ctx.unique_name("sim2real-ct-"),
    )
    pool_id = created["PoolId"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_pool(ctx, sms, pool_id)))
    assert _POOL_ID.match(pool_id), f"PoolId has an unexpected shape: {pool_id!r}"
    want_arn = f"arn:aws:sms-voice:{ctx.region}:{ctx.account}:pool/{pool_id}"
    assert created["PoolArn"] == want_arn, f"PoolArn has an unexpected shape: {created['PoolArn']!r}"

    pool = _wait_for(
        ctx, lambda: sms.describe_pools(PoolIds=[pool_id])["Pools"][0],
        lambda p: p["Status"] == "ACTIVE", f"pool {pool_id} ACTIVE",
    )
    assert pool["PoolArn"] == want_arn, f"DescribePools PoolArn has an unexpected shape: {pool['PoolArn']!r}"
    assert pool["MessageType"] == "TRANSACTIONAL", f"pool MessageType read back {pool['MessageType']!r}"
    assert pool["DeletionProtectionEnabled"] is False, (
        f"pool DeletionProtectionEnabled read back {pool['DeletionProtectionEnabled']!r}, the create set False"
    )
    inherited = {k: pool[k] for k in ("OptOutListName", "SelfManagedOptOutsEnabled", "TwoWayEnabled")}
    from_number = {k: held[k] for k in inherited}
    assert inherited == from_number, (
        f"the pool's opt-out and two-way settings {inherited!r} differ from its number's {from_number!r}"
    )
    pool_keywords = sms.describe_keywords(OriginationIdentity=pool_id, Keywords=[keyword])["Keywords"]
    got = [(k["Keyword"], k["KeywordMessage"], k["KeywordAction"]) for k in pool_keywords]
    assert got == [(keyword, reply, "AUTOMATIC_RESPONSE")], (
        f"the pool's copy of the keyword set on its number reads back {got!r}"
    )

    tag_read = sms.list_tags_for_resource(ResourceArn=want_arn)["Tags"]
    assert sorted((t["Key"], t["Value"]) for t in tag_read) == sorted(
        (t["Key"], t["Value"]) for t in tag_list
    ), f"the pool's tags read back {tag_read!r}"

    members = [
        o["OriginationIdentity"]
        for page in sms.get_paginator("list_pool_origination_identities").paginate(PoolId=pool_id)
        for o in page["OriginationIdentities"]
    ]
    assert members == [number_id], f"the pool's origination identities are {members!r}"
    owner = _wait_for(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0],
        lambda n: n.get("PoolId") == pool_id, f"number {number_id} naming its pool",
    )
    assert owner["PoolId"] == pool_id, f"the number names pool {owner.get('PoolId')!r}"

    _drop_pool(ctx, sms, pool_id)
    code, message = _refusal(lambda: sms.describe_pools(PoolIds=[pool_id]))
    masked = (message or "").replace(pool_id, "<pool-id>")
    assert (code, masked) == (
        "ResourceNotFoundException", 'Resource Not Found - ResourceType="pool" ResourceId="<pool-id>"'
    ), f"reading the deleted pool gave {code!r}: {masked!r}"
    freed = _wait_for(
        ctx, lambda: sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0],
        lambda n: "PoolId" not in n, f"number {number_id} leaving its deleted pool",
    )
    assert freed["Status"] == "ACTIVE", f"the freed number's status is {freed['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
