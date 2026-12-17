"""portal-listing-pages-hold-each-created-portal-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'portal-listing-pages-hold-each-created-portal-once'
GROUP = 'listing'
SERVICES = ['apiportal']

_COLORS = {
    "backgroundColor": "#F4F6F8",
    "navigationColor": "#2D3E50",
    "headerColor": "#2D3E50",
    "textColor": "#161616",
    "accentColor": "#1565C0",
    "errorValidationColor": "#B71C1C",
}


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_portal(ctx, ap, name: str) -> dict:
    out = ap.create_portal(
        portalContent={"displayName": name, "theme": {"customColors": dict(_COLORS)}},
        endpointConfiguration={"none": {}},
        authorization={"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"},
        tags={"sim2real": CHECK},
    )
    pid = out["portalId"]
    ctx.on_cleanup(_teardown(lambda p=pid: ap.delete_portal(portalId=p), "ResourceNotFoundException"))
    return out


def _walk(ctx, ap, page_size: int, stop=None) -> list[list[str]]:
    """ListPortals pages at ``page_size`` items, as lists of ids, until no token or ``stop(pages)``.

    The walk is bounded by the check's remaining time, never by how many portals the account holds.
    """
    deadline = time.monotonic() + max(10.0, _left(ctx, 300.0) - 45.0)
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = ap.list_portals(**kwargs)
        pages.append([item["portalId"] for item in resp.get("items", [])])
        token = resp.get("nextToken")
        if not token or (stop is not None and stop(pages)):
            return pages
        assert time.monotonic() < deadline, (
            f"ListPortals still returned a nextToken when the time ran out, after {len(pages)} pages"
        )


def _walk_until(ctx, ap, page_size: int, done, what: str, stop=None) -> list[list[str]]:
    """Re-walk the listing until ``done(pages)`` holds, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(10.0, min(120.0, _left(ctx, 300.0) - 60.0))
    delay = 1.0
    for _ in range(10):
        pages = _walk(ctx, ap, page_size, stop)
        if done(pages):
            return pages
        if time.monotonic() + delay > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 2.0)
    raise AssertionError(f"the ListPortals walk never showed {what}; last walk {len(pages)} page(s)")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListPortals one item per page yields each portal the caller created exactly once,
    each page honours maxResults, and a deleted portal drops out of the listing, reads as not found
    and refuses a second delete as not found.
    """
    ap = ctx.client("apiportal")
    first = _create_portal(ctx, ap, ctx.unique_name("sim2real-behav-portal-a-"))
    second = _create_portal(ctx, ap, ctx.unique_name("sim2real-behav-portal-b-"))
    own = {first["portalId"], second["portalId"]}
    assert len(own) == 2, f"two creates returned {len(own)} distinct portal id(s)"

    def holds_own(pg: list[list[str]]) -> bool:
        return own <= {pid for page in pg for pid in page}

    pages = _walk_until(ctx, ap, 1, holds_own, "both created portals", stop=holds_own)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"pages asked for one item held {oversized!r} items"
    seen = [pid for page in pages for pid in page]
    counts = {pid: seen.count(pid) for pid in own}
    assert counts == {pid: 1 for pid in own}, (
        f"each created portal should appear on exactly one page; occurrences were "
        f"{sorted(counts.values())!r} over {len(pages)} page(s)"
    )

    ap.delete_portal(portalId=first["portalId"])
    after = [
        pid
        for page in _walk_until(
            ctx, ap, 100, lambda pg: all(first["portalId"] not in page for page in pg),
            "the deleted portal gone",
        )
        for pid in page
    ]
    assert after.count(second["portalId"]) == 1, (
        f"the remaining portal appeared {after.count(second['portalId'])} time(s) after the delete"
    )
    got = _error(lambda: ap.get_portal(portalId=first["portalId"]))
    assert got == ("ResourceNotFoundException", "Portal not found"), (
        f"GetPortal on the deleted portal answered {got!r}"
    )
    again = _error(lambda: ap.delete_portal(portalId=first["portalId"]))
    assert again == ("ResourceNotFoundException", "Portal not found"), (
        f"a second DeletePortal on the deleted portal answered {again!r}"
    )
    kept = ap.get_portal(portalId=second["portalId"])
    assert kept["portalContent"]["displayName"] == second["portalContent"]["displayName"], (
        f"the remaining portal reads back as {kept['portalContent']['displayName']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
