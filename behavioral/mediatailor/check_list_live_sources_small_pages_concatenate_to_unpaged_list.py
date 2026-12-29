"""list-live-sources-small-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-live-sources-small-pages-concatenate-to-unpaged-list"
GROUP = "source-location-content"
SERVICES = ["mediatailor"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _pages(mt, location: str, size: int, deadline: float) -> list:
    """Each page's live source names, following NextToken until it is absent."""
    pages, token = [], None
    while True:
        kwargs = {"SourceLocationName": location, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = mt.list_live_sources(**kwargs)
        pages.append([i["LiveSourceName"] for i in page["Items"]])
        token = page.get("NextToken")
        if not token:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"paging did not end before the deadline; pages so far {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging the live sources of a source location one and two at a time yields pages whose
    concatenation is exactly the unpaged list, each live source once and no page over its size.
    """
    mt = ctx.client("mediatailor")
    location = ctx.unique_name("sim2real-mt-loc-")

    mt.create_source_location(
        SourceLocationName=location,
        HttpConfiguration={"BaseUrl": "https://example.com"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda n=location: mt.delete_source_location(SourceLocationName=n),
        "NotFoundException",
    ))

    names = set()
    for idx in range(3):
        live = ctx.unique_name(f"sim2real-mt-live{idx}-")
        mt.create_live_source(
            SourceLocationName=location,
            LiveSourceName=live,
            HttpPackageConfigurations=[
                {"SourceGroup": "hls-main", "Type": "HLS", "Path": f"/feeds/{idx}/index.m3u8"}
            ],
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda n=location, s=live: mt.delete_live_source(
                SourceLocationName=n, LiveSourceName=s
            ),
            "NotFoundException",
        ))
        names.add(live)

    # The new live sources may take a moment to appear in the listing.
    deadline = _deadline(ctx, 60.0)
    while True:
        unpaged = [
            i["LiveSourceName"]
            for page in mt.get_paginator("list_live_sources").paginate(SourceLocationName=location)
            for i in page["Items"]
        ]
        if set(unpaged) == names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged list never showed the 3 live sources: {unpaged!r}")
        time.sleep(1.0)
    assert len(unpaged) == len(names), f"the unpaged list repeats an item: {unpaged!r}"

    for size in (1, 2):
        pages = _pages(mt, location, size, _deadline(ctx, 60.0))
        oversized = [p for p in pages if len(p) > size]
        assert not oversized, f"MaxResults={size} returned larger pages {oversized!r}"
        joined = [n for p in pages for n in p]
        assert len(joined) == len(set(joined)), (
            f"MaxResults={size} paging returned an item twice: {pages!r}"
        )
        assert sorted(joined) == sorted(unpaged), (
            f"MaxResults={size} pages {pages!r} do not concatenate to the unpaged list {unpaged!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
