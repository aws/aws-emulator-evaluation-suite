"""describe-pools-single-item-pages-concatenate-to-full-listing."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-pools-single-item-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["pinpoint-sms-voice-v2"]

_MAX_PAGES = 40
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_PHONE_ID = re.compile(r"^phone-[a-z0-9]+$")
_POOL_ID = re.compile(r"^pool-[a-z0-9]+$")
_POOL_ARN = re.compile(r"^arn:aws[a-z-]*:sms-voice:[a-z0-9-]+:\d{12}:pool/pool-[a-z0-9]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what, budget_s=120.0):
    """read() until done(value) holds, under the check's remaining time."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 30, 10))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not converge; last read {value!r}")
        time.sleep(2)


def _delete_pool(ctx, client, pool_id):
    """Delete the pool and wait until it no longer describes, so its number can be released."""
    try:
        client.delete_pool(PoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone():
        try:
            client.describe_pools(PoolIds=[pool_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"deleting pool {pool_id}")


def _release_number(ctx, client, phone_id):
    """Release the number once its deleted pool no longer holds it."""
    _poll(
        ctx,
        lambda: client.describe_phone_numbers(PhoneNumberIds=[phone_id])["PhoneNumbers"][0],
        lambda n: not n.get("PoolId"),
        f"number {phone_id} leaving its deleted pool",
    )
    client.release_phone_number(PhoneNumberId=phone_id)


def _pages(client, **kwargs):
    """Each page of DescribePools, as a list of pool ids, followed to the last token."""
    pages, token = [], None
    for _ in range(_MAX_PAGES):
        call = dict(kwargs)
        if token:
            call["NextToken"] = token
        page = client.describe_pools(**call)
        pages.append([p["PoolId"] for p in page.get("Pools") or []])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"DescribePools still returned a NextToken after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pools paged one at a time come back on separate pages whose concatenation holds each
    pool exactly once, the same set the default page size returns.
    """
    client = ctx.client("pinpoint-sms-voice-v2")

    own = []
    for _ in range(2):
        number = client.request_phone_number(
            IsoCountryCode="US",
            MessageType="TRANSACTIONAL",
            NumberCapabilities=["SMS"],
            NumberType="SIMULATOR",
            DeletionProtectionEnabled=False,
            Tags=_TAGS,
        )
        phone_id = number["PhoneNumberId"]
        ctx.on_cleanup(
            _teardown(
                lambda pid=phone_id: _release_number(ctx, client, pid),
                "ResourceNotFoundException",
            )
        )
        assert _PHONE_ID.fullmatch(phone_id), f"PhoneNumberId has an unexpected shape: {phone_id!r}"
        _poll(
            ctx,
            lambda pid=phone_id: client.describe_phone_numbers(PhoneNumberIds=[pid])[
                "PhoneNumbers"
            ][0]["Status"],
            lambda s: s == "ACTIVE",
            f"simulator number {phone_id} becoming ACTIVE",
        )

        pool = client.create_pool(
            OriginationIdentity=number["PhoneNumberArn"],
            IsoCountryCode="US",
            MessageType="TRANSACTIONAL",
            DeletionProtectionEnabled=False,
            Tags=_TAGS,
        )
        pool_id = pool["PoolId"]
        ctx.on_cleanup(lambda p=pool_id: _delete_pool(ctx, client, p))
        assert _POOL_ID.fullmatch(pool_id), f"PoolId has an unexpected shape: {pool_id!r}"
        assert _POOL_ARN.fullmatch(pool["PoolArn"]), (
            f"PoolArn has an unexpected shape: {pool['PoolArn']!r}"
        )
        _poll(
            ctx,
            lambda p=pool_id: client.describe_pools(PoolIds=[p])["Pools"][0]["Status"],
            lambda s: s == "ACTIVE",
            f"pool {pool_id} becoming ACTIVE",
        )
        own.append(pool_id)

    unpaged = [p for page in _pages(client) for p in page]
    assert set(own) <= set(unpaged), (
        f"the default listing is missing {len(set(own) - set(unpaged))} of the {len(own)} pools"
    )

    single = _pages(client, MaxResults=1)
    oversized = [len(p) for p in single if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages holding {oversized!r} pools"
    flat = [p for page in single for p in page]
    twice = sum(1 for p in own if flat.count(p) > 1)
    assert twice == 0, f"{twice} of the pools were returned on more than one page"

    own_pages = {i for i, page in enumerate(single) for p in page if p in own}
    assert len(own_pages) == len(own), (
        f"the {len(own)} pools sat on pages {sorted(own_pages)!r}, expected one page each"
    )
    paged_own = sorted(p for p in flat if p in own)
    assert paged_own == sorted(own), (
        f"single-item paging returned {len(paged_own)} of the {len(own)} pools"
    )
    unpaged_own = sorted(p for p in unpaged if p in own)
    assert paged_own == unpaged_own, (
        f"paged listing held {len(paged_own)} pools, the default listing {len(unpaged_own)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
