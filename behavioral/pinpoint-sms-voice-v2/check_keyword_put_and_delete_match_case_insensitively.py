"""keyword-put-and-delete-match-case-insensitively."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keyword-put-and-delete-match-case-insensitively"
GROUP = "keywords"
SERVICES = ["pinpoint-sms-voice-v2"]

_TAG = [{"Key": "sim2real", "Value": "keyword-upsert"}]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str):
    """Poll ``read()`` until ``done(value)`` holds, inside the check's remaining time."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _number(sms, number_id: str) -> dict:
    return sms.describe_phone_numbers(PhoneNumberIds=[number_id])["PhoneNumbers"][0]


def _pool_gone(sms, pool_id: str) -> bool:
    try:
        sms.describe_pools(PoolIds=[pool_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_pool(ctx, sms, pool_id: str) -> None:
    sms.delete_pool(PoolId=pool_id)
    _wait(ctx, lambda: _pool_gone(sms, pool_id), bool, f"pool {pool_id} deletion")


def _release_number(ctx, sms, number_id: str) -> None:
    """Release once the number has left every pool and settled back to ACTIVE."""
    _wait(
        ctx,
        lambda: _number(sms, number_id),
        lambda n: n["Status"] == "ACTIVE" and not n.get("PoolId"),
        f"number {number_id} leaving its pool",
    )
    sms.release_phone_number(PhoneNumberId=number_id)


def _keywords(sms, identity: str) -> dict:
    found = {}
    token = None
    while True:
        kwargs = {"OriginationIdentity": identity}
        if token:
            kwargs["NextToken"] = token
        page = sms.describe_keywords(**kwargs)
        for k in page["Keywords"]:
            found[k["Keyword"]] = (k["KeywordAction"], k["KeywordMessage"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A keyword put again in another letter case replaces the first rather than adding a second,
    and a delete naming it in a third case removes it, leaving the default keywords in place.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/keywords.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")

    number = sms.request_phone_number(
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        NumberCapabilities=["SMS"],
        NumberType="SIMULATOR",
        DeletionProtectionEnabled=False,
        Tags=_TAG,
    )
    number_id = number["PhoneNumberId"]
    ctx.on_cleanup(
        _teardown(lambda nid=number_id: _release_number(ctx, sms, nid), "ResourceNotFoundException")
    )
    assert number_id.startswith("phone-") and len(number_id) == 38, (
        f"RequestPhoneNumber returned PhoneNumberId {number_id!r}, not phone- and 32 hex digits"
    )
    _wait(ctx, lambda: _number(sms, number_id), lambda n: n["Status"] == "ACTIVE", "number ACTIVE")

    pool = sms.create_pool(
        OriginationIdentity=number_id,
        IsoCountryCode="US",
        MessageType="TRANSACTIONAL",
        DeletionProtectionEnabled=False,
        Tags=_TAG,
    )
    pool_id = pool["PoolId"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _delete_pool(ctx, sms, pid), "ResourceNotFoundException")
    )
    assert pool_id.startswith("pool-") and len(pool_id) == 37, (
        f"CreatePool returned PoolId {pool_id!r}, not pool- and 32 hex digits"
    )
    _wait(
        ctx,
        lambda: sms.describe_pools(PoolIds=[pool_id])["Pools"][0]["Status"],
        lambda s: s == "ACTIVE",
        "pool ACTIVE",
    )

    first = "Open weekdays from 9am to 5pm."
    second = "Open every day from 8am to 8pm."
    sms.put_keyword(
        OriginationIdentity=pool_id, Keyword="HOURS", KeywordMessage=first,
        KeywordAction="AUTOMATIC_RESPONSE",
    )
    upsert = sms.put_keyword(
        OriginationIdentity=pool_id, Keyword="hours", KeywordMessage=second,
        KeywordAction="AUTOMATIC_RESPONSE",
    )
    assert upsert["KeywordMessage"] == second, f"PutKeyword echoed {upsert!r}"

    on_pool = _keywords(sms, pool_id)
    matches = {k: v for k, v in on_pool.items() if k.upper() == "HOURS"}
    assert len(matches) == 1, (
        f"the pool holds {sorted(matches)!r} for HOURS in two letter cases; expected exactly one keyword"
    )
    assert list(matches.values())[0] == ("AUTOMATIC_RESPONSE", second), (
        f"the pool's HOURS keyword reads {matches!r}; the second put should have replaced its message"
    )
    defaults = {k: v[0] for k, v in on_pool.items() if k.upper() != "HOURS"}
    assert defaults == {"HELP": "AUTOMATIC_RESPONSE", "STOP": "OPT_OUT"}, (
        f"the pool's other keywords are {defaults!r}; expected only the defaults HELP and STOP"
    )

    removed = sms.delete_keyword(OriginationIdentity=pool_id, Keyword="Hours")
    assert removed["KeywordMessage"] == second, f"DeleteKeyword returned {removed!r}"
    after = _keywords(sms, pool_id)
    assert sorted(after) == ["HELP", "STOP"], (
        f"the pool's keywords after the delete are {sorted(after)!r}; expected only HELP and STOP"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
