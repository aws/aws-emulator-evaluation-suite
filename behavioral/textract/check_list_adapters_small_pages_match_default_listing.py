"""list-adapters-small-pages-match-default-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-adapters-small-pages-match-default-listing'
GROUP = 'adapters'
SERVICES = ['textract']

_PAGE = 2
_COUNT = 3


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(tx, page_size):
    """All pages of ListAdapters at ``page_size`` (None: the service default), as lists of rows."""
    pages, token = [], None
    for _ in range(300):
        req = {} if page_size is None else {"MaxResults": page_size}
        if token:
            req["NextToken"] = token
        answer = tx.list_adapters(**req)
        pages.append(answer.get("Adapters") or [])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListAdapters kept returning a NextToken for 300 pages")


def _until(ctx, read, ok, what: str):
    """Poll ``read()`` until ``ok(value)``, bounded by the run's remaining time."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAdapters read two items per page yields each new adapter exactly once, in pages of at
    most two, with the same name, feature types and creation time as the default-size listing.

    Reference: https://docs.aws.amazon.com/textract/latest/APIReference/API_ListAdapters.html
    """
    tx = ctx.client("textract")
    mine = {}
    for i in range(_COUNT):
        features = ["QUERIES"]
        name = ctx.unique_name(f"sim2real-pgadp{i}-")
        adapter_id = tx.create_adapter(
            AdapterName=name, FeatureTypes=features, Tags={"sim2real": CHECK}
        )["AdapterId"]
        ctx.on_cleanup(
            _teardown(lambda a=adapter_id: tx.delete_adapter(AdapterId=a),
                      "ResourceNotFoundException")
        )
        assert isinstance(adapter_id, str) and 12 <= len(adapter_id) <= 1011, (
            f"adapter {i} came back with id {adapter_id!r}"
        )
        mine[adapter_id] = (name, features)
    assert len(mine) == _COUNT, f"{_COUNT} creates gave {len(mine)} distinct ids"

    def own_rows(pages):
        return [row for page in pages for row in page if row["AdapterId"] in mine]

    default_pages = _until(
        ctx, lambda: _walk(tx, None),
        lambda pages: {r["AdapterId"] for r in own_rows(pages)} == set(mine),
        "all new adapters in the default listing",
    )
    small_pages = _until(
        ctx, lambda: _walk(tx, _PAGE),
        lambda pages: {r["AdapterId"] for r in own_rows(pages)} == set(mine),
        "all new adapters in the small-page listing",
    )

    sizes = [len(page) for page in small_pages]
    assert max(sizes) <= _PAGE, f"MaxResults={_PAGE} pages held {sizes!r} adapters"
    assert len(small_pages) >= 2, (
        f"{len(mine)} adapters at MaxResults={_PAGE} came back in {len(small_pages)} page(s)"
    )

    small = own_rows(small_pages)
    default = own_rows(default_pages)
    for label, rows in (("small pages", small), ("default listing", default)):
        ids = [r["AdapterId"] for r in rows]
        assert len(ids) == len(set(ids)) == len(mine), (
            f"the {label} hold {len(ids)} rows for {len(set(ids))} own adapters"
        )

    by_id = {r["AdapterId"]: r for r in default}
    for row in small:
        name, features = mine[row["AdapterId"]]
        assert (row["AdapterName"], row["FeatureTypes"]) == (name, features), (
            f"a small page lists {row.get('AdapterName')!r} {row.get('FeatureTypes')!r}, "
            f"expected {name!r} {features!r}"
        )
        other = by_id[row["AdapterId"]]
        assert (row["AdapterName"], row["FeatureTypes"], row["CreationTime"]) == (
            other["AdapterName"], other["FeatureTypes"], other["CreationTime"]
        ), f"the two listings disagree on an adapter: {row!r} versus {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
