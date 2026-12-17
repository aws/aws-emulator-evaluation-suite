"""list-spaces-single-item-pages-cover-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-spaces-single-item-pages-cover-unpaged-list'
GROUP = 'pagination'
SERVICES = ['opensearchmemory']

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


def _past_provisioning(ctx, osm, space_id: str, budget_s: float = 900.0) -> str:
    """Status GetSpace reports once the space has left CREATING and UPDATING."""
    deadline = time.monotonic() + min(budget_s, max(_left(ctx, budget_s) - 120.0, 30.0))
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} when the wait ran out")
        time.sleep(2)


def _destroy(ctx, osm, space_id: str) -> None:
    """Delete the space after provisioning ends, then read until it is not found."""
    try:
        if _past_provisioning(ctx, osm, space_id, budget_s=600.0) != "DELETING":
            osm.delete_space(spaceId=space_id)
        deadline = time.monotonic() + 600
        while osm.get_space(spaceId=space_id)["status"] in ("DELETING", "DELETED"):
            if time.monotonic() > deadline:
                raise AssertionError("space still deleting after 600s")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    raise AssertionError("the space left DELETING without being removed")


def _one_by_one(osm, own: set[str], limit: int) -> list[list[str]]:
    """ListSpaces pages at maxResults=1, following nextToken until every id in ``own`` is seen.

    ``limit`` exceeds every space the large-page list holds or this check created, so it bounds
    a token chain that outruns the account's inventory, never the inventory itself.
    """
    pages, token = [], None
    while True:
        kwargs = {"maxResults": 1} | ({"nextToken": token} if token else {})
        resp = osm.list_spaces(**kwargs)
        pages.append([s["spaceId"] for s in resp["spaces"]])
        token = resp.get("nextToken")
        if not token or own <= {i for page in pages for i in page}:
            return pages
        if len(pages) >= limit:
            raise AssertionError(
                f"ListSpaces issued {len(pages)} single-item pages, more than the "
                f"{limit - 1} spaces the account holds"
            )


def _unpaged(osm) -> list[str]:
    """Every space id ListSpaces returns at its largest page size."""
    ids = []
    for page in osm.get_paginator("list_spaces").paginate(PaginationConfig={"PageSize": 100}):
        ids.extend(s["spaceId"] for s in page["spaces"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListSpaces paged one item at a time lists each space this check created exactly once, as
    the large-page list does, never puts more than one space on a page, and refuses a nextToken it
    never issued.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    own = []
    for i in range(3):
        created = osm.create_space(
            name=ctx.unique_name(f"sim2real-osm-page{i}-"),
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        space_id = created["spaceId"]
        ctx.on_cleanup(lambda sid=space_id: _destroy(ctx, osm, sid))
        assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"
        own.append(space_id)
    for space_id in own:
        settled = _past_provisioning(ctx, osm, space_id)
        assert settled == "ACTIVE", f"a new space settled on {settled!r}, expected 'ACTIVE'"

    deadline = time.monotonic() + 120
    while True:
        whole = _unpaged(osm)
        pages = _one_by_one(osm, set(own), len(set(whole) | set(own)) + 1)
        paged = [i for page in pages for i in page]
        if set(own) <= set(whole) and set(own) <= set(paged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 120s the large-page list holds {len(set(own) & set(whole))} and the "
                f"single-item pages {len(set(own) & set(paged))} of the 3 new spaces"
            )
        time.sleep(2)

    oversized = [len(page) for page in pages if len(page) > 1]
    assert not oversized, f"maxResults=1 returned pages of {oversized!r} items"
    for space_id in own:
        assert paged.count(space_id) == 1, (
            f"a new space appears {paged.count(space_id)} times across the single-item pages"
        )
        assert whole.count(space_id) == 1, (
            f"a new space appears {whole.count(space_id)} times in the large-page list"
        )

    got = _refusal(lambda: osm.list_spaces(maxResults=1, nextToken="sim2real-never-issued"))
    assert got == ("ValidationException", "Invalid nextToken: Invalid pagination token"), (
        f"ListSpaces with a token it never issued answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
