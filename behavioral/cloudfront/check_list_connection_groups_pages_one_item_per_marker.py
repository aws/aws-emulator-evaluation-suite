"""list-connection-groups-pages-one-item-per-marker."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connection-groups-pages-one-item-per-marker"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_MAX_PAGES = 40
_WALKS = 6


def _remove_group(ctx, cf, group_id: str) -> None:
    """Disable the group if needed, delete it, and poll until it reads EntityNotFound."""
    try:
        got = cf.get_connection_group(Identifier=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return
        raise
    etag = got["ETag"]
    if got["ConnectionGroup"].get("Enabled"):
        etag = cf.update_connection_group(Id=group_id, IfMatch=etag, Enabled=False)["ETag"]
    cf.delete_connection_group(Id=group_id, IfMatch=etag)
    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() - 10.0))
    while True:
        try:
            cf.get_connection_group(Identifier=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("connection group still readable after its delete")
        time.sleep(2)


def _walk(cf) -> list[list[str]]:
    """Every page of ListConnectionGroups at MaxItems=1, following NextMarker to the end."""
    pages: list[list[str]] = []
    marker = None
    for _ in range(_MAX_PAGES):
        kwargs = {"MaxItems": 1}
        if marker is not None:
            kwargs["Marker"] = marker
        resp = cf.list_connection_groups(**kwargs)
        ids = [g["Id"] for g in resp.get("ConnectionGroups", [])]
        nxt = resp.get("NextMarker")
        assert len(ids) <= 1, f"MaxItems=1 page returned {len(ids)} items"
        if nxt:
            assert len(ids) == 1, f"a page carrying NextMarker must be full at MaxItems=1, got {len(ids)} items"
        pages.append(ids)
        if not nxt:
            return pages
        marker = nxt
    raise AssertionError(f"ListConnectionGroups still returned NextMarker after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConnectionGroups at MaxItems=1 returns full pages with a NextMarker that, passed back as
    Marker, yields the following page; the walk reaches both own groups once each and ends tokenless.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ListConnectionGroups.html
    """
    cf = ctx.client("cloudfront")
    own = []
    for label in ("first", "second"):
        created = cf.create_connection_group(
            Name=ctx.unique_name(f"sim2real-behav-pagegrp-{label}-"),
            Enabled=False,
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )
        group_id = created["ConnectionGroup"]["Id"]
        ctx.on_cleanup(lambda g=group_id: _remove_group(ctx, cf, g))
        assert group_id.startswith("cg_") and len(group_id) > 3, f"connection group id has an unexpected shape: {group_id!r}"
        own.append(group_id)

    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 120.0))
    for _ in range(_WALKS):
        pages = _walk(cf)
        flat = [i for page in pages for i in page]
        if all(i in flat for i in own) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert len(pages) >= 2, f"two own groups at MaxItems=1 must span at least 2 pages, got {len(pages)}"
    assert len(pages[0]) == 1, f"the first page must be full at MaxItems=1, got {len(pages[0])} items"
    duplicates = sorted({i for i in flat if flat.count(i) > 1})
    assert not duplicates, f"{len(duplicates)} group id(s) appeared on more than one page"
    missing = [i for i in own if i not in flat]
    assert not missing, f"{len(missing)} of the 2 own groups never appeared across {len(pages)} pages"
    own_pages = [n for n, page in enumerate(pages) if any(i in own for i in page)]
    assert len(own_pages) == 2, f"the 2 own groups must sit on 2 distinct pages, got page indexes {own_pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
