"""list-products-small-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-products-small-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["apiportal"]

_PRODUCT_ID = re.compile(r"^[a-z0-9]{10,30}$")
_COUNT = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ap, **kwargs) -> tuple[list[str], int]:
    """Every productId across the pages of ListProducts, in page order, and the page count."""
    ids: list[str] = []
    pages = 0
    token = None
    while True:
        call = dict(kwargs)
        if token:
            call["nextToken"] = token
        page = ap.list_products(**call)
        pages += 1
        ids.extend(item["productId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids, pages
        if pages > 500:
            raise AssertionError(f"ListProducts still returned a nextToken after {pages} pages")


def _until_listed(ap, wanted: set[str], ctx) -> list[str]:
    """Poll the unpaged listing until every id in ``wanted`` appears in it."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 30.0 if left is not None else 120.0)
    while True:
        ids, _ = _walk(ap)
        if wanted <= set(ids):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListProducts never listed all {len(wanted)} created products; "
                f"{len(wanted - set(ids))} still missing"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProducts paged one item at a time yields exactly the products the unpaged listing holds,
    each once and in the same order, so a client that follows nextToken neither drops nor repeats a product.
    """
    ap = ctx.client("apiportal")
    created: set[str] = set()
    for n in range(_COUNT):
        name = ctx.unique_name(f"sim2real-ap-page{n}-")
        resp = ap.create_product(
            displayName=name,
            description=f"paging member {n}",
            tags={"sim2real": CHECK},
        )
        pid = resp["productId"]
        ctx.on_cleanup(
            _teardown(lambda p=pid: ap.delete_product(productId=p), "ResourceNotFoundException")
        )
        assert _PRODUCT_ID.match(pid), f"CreateProduct returned productId {pid!r}"
        assert re.match(
            rf"^arn:aws[a-z-]*:apiportal:{ctx.region}:{ctx.account}:products/{pid}$",
            resp["productArn"],
        ), f"CreateProduct returned productArn {resp['productArn']!r} for its productId"
        created.add(pid)
    assert len(created) == _COUNT, f"{_COUNT} creates returned {len(created)} distinct productIds"

    unpaged = _until_listed(ap, created, ctx)
    unpaged_own = [p for p in unpaged if p in created]
    assert len(unpaged_own) == _COUNT, (
        f"the unpaged listing holds the created products {len(unpaged_own)} times, expected {_COUNT}"
    )

    paged, pages = _walk(ap, maxResults=1)
    paged_own = [p for p in paged if p in created]
    assert pages >= _COUNT, f"maxResults=1 over at least {_COUNT} products gave {pages} page(s)"
    assert len(paged_own) == len(set(paged_own)), (
        f"a created product appeared on more than one page: {len(paged_own)} entries "
        f"for {len(set(paged_own))} products"
    )
    assert set(paged_own) == created, (
        f"paging with maxResults=1 returned {len(set(paged_own))} of the {_COUNT} created products"
    )
    order = {p: i for i, p in enumerate(unpaged_own)}
    assert paged_own == unpaged_own, (
        "the one-item pages list the created products in a different order than the unpaged "
        f"listing: positions {[order[p] for p in paged_own]}"
    )
    duplicates = len(paged) - len(set(paged))
    assert duplicates == 0, f"paging with maxResults=1 returned {duplicates} repeated productId(s)"

    first = ap.list_products(maxResults=1)
    assert len(first["items"]) == 1, (
        f"maxResults=1 returned {len(first['items'])} items on its first page"
    )
    assert first.get("nextToken"), "a one-item first page over several products carried no nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
