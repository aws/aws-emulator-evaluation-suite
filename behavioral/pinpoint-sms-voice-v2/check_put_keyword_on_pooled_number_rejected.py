"""put-keyword-on-pooled-number-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-keyword-on-pooled-number-rejected"
GROUP = "keywords"
SERVICES = ["pinpoint-sms-voice-v2"]

_TAGS = [{"Key": "sim2real", "Value": "pooled-number-keyword"}]
_NUMBER_ID = re.compile(r"phone-[0-9a-f]{32}")


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so a delete fails loudly unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _until(ctx, read, ok, label: str):
    """Re-read until ``ok`` accepts the value, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {label}; last value {value!r}")
        time.sleep(2)


def _phone(sms, number_id: str) -> dict:
    return sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]


def _pool_absent(sms, pool_id: str) -> bool:
    try:
        sms.describe_pools(PoolIds=[pool_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_pool(ctx, sms, pool_id: str) -> None:
    sms.delete_pool(PoolId=pool_id)
    _until(ctx, lambda: _pool_absent(sms, pool_id), bool, f"pool {pool_id} to be deleted")


def _settled_outside_pool(n: dict) -> bool:
    return n["Status"] == "ACTIVE" and not n.get("PoolId")


def _release(ctx, sms, number_id: str) -> None:
    _until(ctx, lambda: _phone(sms, number_id), _settled_outside_pool, f"{number_id} out of its pool")
    sms.release_phone_number(PhoneNumberId=number_id)


def _keyword_names(sms, identity: str) -> set:
    names = set()
    kwargs = {"OriginationIdentity": identity}
    while True:
        page = sms.describe_keywords(**kwargs)
        names.update(k["Keyword"] for k in page["Keywords"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A number that belongs to a pool takes no keyword of its own: the pool holds them, and the
    same keyword is accepted on the number once its pool is deleted.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/keywords.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")

    requested = sms.request_phone_number(
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        NumberCapabilities=["SMS"],
        NumberType="SIMULATOR",
        DeletionProtectionEnabled=False,
        Tags=_TAGS,
    )
    number_id = requested["PhoneNumberId"]
    ctx.on_cleanup(
        _teardown(lambda nid=number_id: _release(ctx, sms, nid), "ResourceNotFoundException")
    )
    assert number_id.startswith("phone-") and len(number_id) == 38, (
        f"PhoneNumberId {number_id!r} is not phone- followed by 32 hex digits"
    )
    _until(ctx, lambda: _phone(sms, number_id)["Status"], lambda s: s == "ACTIVE", "number ACTIVE")

    created = sms.create_pool(
        OriginationIdentity=number_id,
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False,
        Tags=_TAGS,
    )
    pool_id = created["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _remove_pool(ctx, sms, pid), "ResourceNotFoundException")
    )
    assert pool_id.startswith("pool-") and len(pool_id) == 37, (
        f"PoolId {pool_id!r} is not pool- followed by 32 hex digits"
    )
    _until(
        ctx,
        lambda: sms.describe_pools(PoolIds=[pool_id])["Pools"][0]["Status"],
        lambda s: s == "ACTIVE",
        "pool ACTIVE",
    )

    keyword = {
        "Keyword": "RATES",
        "KeywordMessage": "Standard message and data rates may apply.",
        "KeywordAction": "AUTOMATIC_RESPONSE",
    }
    on_pool = sms.put_keyword(OriginationIdentity=pool_id, **keyword)
    assert on_pool["Keyword"] == "RATES" and on_pool["OriginationIdentity"] == pool_id, (
        f"PutKeyword on the pool returned {on_pool!r}"
    )
    assert "RATES" in _keyword_names(sms, pool_id), "the keyword put on the pool is not listed on it"

    own = {
        "Keyword": "INFO",
        "KeywordMessage": "Reply HELP for help or STOP to opt out.",
        "KeywordAction": "AUTOMATIC_RESPONSE",
    }
    code, message = _refusal(lambda: sms.put_keyword(OriginationIdentity=number_id, **own))
    masked = _NUMBER_ID.sub("<phone-number-id>", message)
    assert (code, masked) == (
        "ConflictException",
        'Conflict Occurred - Reason="PHONE_NUMBER_ASSOCIATED_TO_POOL" '
        'ResourceType="phone-number" ResourceId="<phone-number-id>"',
    ), f"PutKeyword on a pooled number answered {code!r} with message template {masked!r}"
    assert _NUMBER_ID.findall(message) == [number_id], (
        "the refusal's ResourceId does not name the pooled number the request addressed"
    )

    _remove_pool(ctx, sms, pool_id)
    _until(ctx, lambda: _phone(sms, number_id), _settled_outside_pool, "number out of its pool")
    left = _keyword_names(sms, number_id)
    assert "INFO" not in left, (
        f"the refused keyword is listed on the number after it left its pool: {sorted(left)!r}"
    )

    accepted = sms.put_keyword(OriginationIdentity=number_id, **own)
    assert accepted["OriginationIdentity"] == number_id and accepted["Keyword"] == "INFO", (
        f"the same PutKeyword on the number outside any pool returned {accepted!r}"
    )
    assert "INFO" in _keyword_names(sms, number_id), (
        "the keyword accepted on the number outside any pool is not listed on it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
