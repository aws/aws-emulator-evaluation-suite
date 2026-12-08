"""key-value-store-list-pages-by-marker."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-list-pages-by-marker"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_PAGE_CAP = 40
_WALK_ATTEMPTS = 5


def _wait_ready(ctx, cf, name: str) -> dict:
    """Describe the store until it reports READY, bounded by the time the check has left."""
    left = ctx.time_left()
    budget = max(30.0, (left if left is not None else 240.0) - 60.0)
    deadline = time.monotonic() + budget
    while True:
        desc = cf.describe_key_value_store(Name=name)
        status = desc["KeyValueStore"]["Status"]
        if status == "READY":
            return desc
        assert status != "FAILED", f"store {name!r} reached FAILED"
        if time.monotonic() >= deadline:
            raise AssertionError(f"store {name!r} was still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _delete_store(ctx, cf, name: str) -> None:
    """Delete the store once it is READY; a store already gone is fine."""
    try:
        etag = _wait_ready(ctx, cf, name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _walk(cf) -> list[dict]:
    """Every page of the listing at one item per page, each Marker taken from the page before."""
    pages = []
    marker = None
    for _ in range(_PAGE_CAP):
        kwargs = {"MaxItems": "1"}
        if marker is not None:
            kwargs["Marker"] = marker
        page = cf.list_key_value_stores(**kwargs)["KeyValueStoreList"]
        pages.append(page)
        marker = page.get("NextMarker")
        if not marker:
            return pages
    raise AssertionError(f"listing still carried NextMarker after {_PAGE_CAP} pages of one item")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListKeyValueStores with MaxItems=1 returns full pages that each carry NextMarker; passing it
    back as Marker reaches every own store exactly once, and the last page carries no marker."""
    cf = ctx.client("cloudfront")
    names = [ctx.unique_name("sim2real-behav-kvpage-") for _ in range(2)]

    for name in names:
        created = cf.create_key_value_store(
            Name=name,
            Comment="paging member",
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )
        ctx.on_cleanup(lambda n=name: _delete_store(ctx, cf, n))
        assert created["KeyValueStore"]["Name"] == name, (
            f"create returned Name {created['KeyValueStore']['Name']!r}, expected {name!r}"
        )
        arn = created["KeyValueStore"]["ARN"]
        assert re.fullmatch(r"arn:aws[a-z-]*:cloudfront::\d{12}:key-value-store/[0-9a-f-]{36}", arn), (
            f"create returned an ARN of unexpected shape: {arn!r}"
        )
        assert arn.endswith("/" + created["KeyValueStore"]["Id"]), (
            f"ARN {arn!r} does not end in the store Id {created['KeyValueStore']['Id']!r}"
        )
    for name in names:
        _wait_ready(ctx, cf, name)

    # A listing read moments after the creates may not show both yet: re-walk until it does.
    seen: list[str] = []
    pages: list[dict] = []
    for attempt in range(_WALK_ATTEMPTS):
        pages = _walk(cf)
        seen = [item["Name"] for page in pages for item in (page.get("Items") or [])]
        if all(name in seen for name in names):
            break
        time.sleep(2 * (attempt + 1))

    for name in names:
        assert seen.count(name) == 1, (
            f"own store {name!r} appeared {seen.count(name)} time(s) across {len(pages)} page(s)"
        )
    assert len(seen) == len(set(seen)), (
        f"a store appeared on more than one page: {sorted(n for n in set(seen) if seen.count(n) > 1)!r}"
    )

    first = pages[0]
    assert len(first.get("Items") or []) == 1, (
        f"first page held {len(first.get('Items') or [])} item(s) with MaxItems=1, expected 1"
    )
    assert first.get("NextMarker"), (
        f"first page carried no NextMarker though at least two stores exist: {first!r}"
    )
    assert str(first.get("MaxItems")) == "1", (
        f"first page echoed MaxItems {first.get('MaxItems')!r}, expected 1"
    )
    for i, page in enumerate(pages):
        count = len(page.get("Items") or [])
        assert count <= 1, f"page {i} held {count} items with MaxItems=1"
        assert str(page.get("Quantity")) == str(count), (
            f"page {i} reported Quantity {page.get('Quantity')!r} for {count} item(s)"
        )
        if page.get("NextMarker"):
            assert count == 1, f"page {i} carried NextMarker but held {count} item(s)"
    assert not pages[-1].get("NextMarker"), (
        f"last page still carried NextMarker: {pages[-1].get('NextMarker')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
