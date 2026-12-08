"""list-connection-groups-marker-of-deleted-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connection-groups-marker-of-deleted-group-rejected"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_NOT_FOUND = "The specified connection group does not exist."


def _refusal(fn) -> tuple[str, str, int]:
    """``(code, message, status)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _gone(ctx, cf, group_id: str) -> None:
    """Poll GetConnectionGroup until it answers EntityNotFound."""
    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() - 30.0))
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


def _remove_group(ctx, cf, group_id: str) -> None:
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
    _gone(ctx, cf, group_id)


_PAGE_CAP = 40


def _ordered_ids(cf) -> list[str]:
    """Group ids in listing order, read one per page at MaxItems=1 until a page has no NextMarker."""
    seen: list[str] = []
    kwargs: dict = {"MaxItems": 1}
    for _ in range(_PAGE_CAP):
        resp = cf.list_connection_groups(**kwargs)
        ids = [g["Id"] for g in resp.get("ConnectionGroups", [])]
        assert len(ids) <= 1, f"a MaxItems=1 page held {len(ids)} items"
        seen.extend(ids)
        token = resp.get("NextMarker")
        if not token:
            return seen
        kwargs = {"MaxItems": 1, "Marker": token}
    raise AssertionError(f"the listing still carried NextMarker after {_PAGE_CAP} pages")


def _listing_with(ctx, cf, wanted: list[str]) -> list[str]:
    """The ordered listing once every id in ``wanted`` is on it, polled under the time budget."""
    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        ordered = _ordered_ids(cf)
        if all(i in ordered for i in wanted):
            return ordered
        if time.monotonic() > deadline:
            missing = sum(1 for i in wanted if i not in ordered)
            raise AssertionError(f"{missing} own group(s) never appeared in the listing")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListConnectionGroups resumes after a live group's id passed as Marker, returning the group that
    follows it in the unmarked listing; once that group is deleted the same Marker is refused with
    EntityNotFound (404), and the unmarked listing still holds the surviving group.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ListConnectionGroups.html
    """
    cf = ctx.client("cloudfront")
    own: list[str] = []
    for label in ("a", "b"):
        created = cf.create_connection_group(
            Name=ctx.unique_name(f"sim2real-behav-markergrp-{label}-"),
            Enabled=False,
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )
        group_id = created["ConnectionGroup"]["Id"]
        ctx.on_cleanup(lambda g=group_id: _remove_group(ctx, cf, g))
        assert group_id.startswith("cg_") and len(group_id) > 3, f"connection group id has an unexpected shape: {group_id!r}"
        own.append(group_id)

    ordered = _listing_with(ctx, cf, own)
    assert len(ordered) == len(set(ordered)), "a group id appeared on more than one page of the listing"
    marker_id = min(own, key=ordered.index)
    survivor = next(g for g in own if g != marker_id)
    follower = ordered[ordered.index(marker_id) + 1]

    live = cf.list_connection_groups(Marker=marker_id, MaxItems=1)
    page = [g["Id"] for g in live.get("ConnectionGroups", [])]
    assert page == [follower], (
        f"Marker naming a live group must resume at the group after it in the listing; "
        f"got {len(page)} item(s), matching the following group: {page == [follower]}"
    )

    etag = cf.get_connection_group(Identifier=marker_id)["ETag"]
    cf.delete_connection_group(Id=marker_id, IfMatch=etag)
    _gone(ctx, cf, marker_id)

    got = _refusal(lambda: cf.list_connection_groups(Marker=marker_id, MaxItems=1))
    assert got == ("EntityNotFound", _NOT_FOUND, 404), (
        f"a Marker naming a deleted group must be refused as {('EntityNotFound', _NOT_FOUND, 404)!r}, got {got!r}"
    )

    after = _listing_with(ctx, cf, [survivor])
    assert marker_id not in after, "the deleted group is still listed after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
