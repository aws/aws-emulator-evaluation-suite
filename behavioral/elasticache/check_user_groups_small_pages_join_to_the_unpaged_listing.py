"""user-groups-small-pages-join-to-the-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-groups-small-pages-join-to-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["elasticache"]

_GROUPS = 3
_PAGE = 1
_MAX_PAGES = 500
_ARN = r"^arn:aws[a-z-]*:elasticache:{region}:{account}:usergroup:{gid}$"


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


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 120.0))


def _group_status(ec, gid: str) -> str | None:
    try:
        found = ec.describe_user_groups(UserGroupId=gid)["UserGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise
    return found[0]["Status"] if found else None


def _wait_group(ctx, ec, gid: str, want: str | None) -> None:
    """Poll the group until its status is ``want`` (None: gone)."""
    deadline = time.monotonic() + _budget(ctx, 600.0)
    status = _group_status(ec, gid)
    while status != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} reads {status!r}, never {want!r}")
        time.sleep(2)
        status = _group_status(ec, gid)


def _delete_group(ctx, ec, gid: str) -> None:
    """Delete the group once it is out of a transitional state, then wait until it is gone."""
    deadline = time.monotonic() + _budget(ctx, 600.0)
    status = _group_status(ec, gid)
    while status not in (None, "active"):
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} stuck in {status!r} before delete")
        time.sleep(2)
        status = _group_status(ec, gid)
    if status is not None:
        _teardown(lambda: ec.delete_user_group(UserGroupId=gid), "UserGroupNotFound")()
    _wait_group(ctx, ec, gid, None)


def _walk(ec, **kwargs) -> list[list[dict]]:
    """Every page of DescribeUserGroups, following Marker to the end."""
    pages: list[list[dict]] = []
    marker = None
    while True:
        args = dict(kwargs)
        if marker:
            args["Marker"] = marker
        resp = ec.describe_user_groups(**args)
        pages.append(resp["UserGroups"])
        marker = resp.get("Marker")
        if not marker:
            return pages
        if len(pages) >= _MAX_PAGES:
            raise AssertionError(f"listing still returned a Marker after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUserGroups walked one record per page returns each of the check's groups exactly once,
    the same set and the same records an unpaged walk returns.
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    user_id = ctx.unique_name("sim2real-pg-u-")
    created_user = ec.create_user(
        UserId=user_id, UserName="default", Engine="redis",
        AccessString="on ~* +@all", NoPasswordRequired=True, Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: ec.delete_user(UserId=user_id), "UserNotFound"))
    assert created_user["UserId"] == user_id, f"CreateUser answered UserId {created_user['UserId']!r}"

    own: list[str] = []
    for i in range(_GROUPS):
        gid = ctx.unique_name(f"sim2real-pg-g{i}-")
        created = ec.create_user_group(UserGroupId=gid, Engine="redis", UserIds=[user_id], Tags=tag)
        ctx.on_cleanup(lambda g=gid: _delete_group(ctx, ec, g))
        arn_re = _ARN.format(region=re.escape(ctx.region), account=ctx.account, gid=re.escape(gid))
        assert re.match(arn_re, created["ARN"]), f"CreateUserGroup ARN has the wrong shape: {created['ARN']!r}"
        own.append(gid)
    for gid in own:
        _wait_group(ctx, ec, gid, "active")

    paged = _walk(ec, MaxRecords=_PAGE)
    oversized = [len(p) for p in paged if len(p) > _PAGE]
    assert not oversized, f"pages with MaxRecords={_PAGE} held more records: sizes {oversized!r}"
    unpaged = _walk(ec)

    paged_own = [g for p in paged for g in p if g["UserGroupId"] in own]
    unpaged_own = [g for p in unpaged for g in p if g["UserGroupId"] in own]
    paged_ids = sorted(g["UserGroupId"] for g in paged_own)
    unpaged_ids = sorted(g["UserGroupId"] for g in unpaged_own)
    assert paged_ids == sorted(own), (
        f"the paged walk returned the check's groups as {paged_ids!r}, expected each of {sorted(own)!r} once"
    )
    assert unpaged_ids == sorted(own), (
        f"the unpaged walk returned the check's groups as {unpaged_ids!r}, expected {sorted(own)!r}"
    )

    def view(g: dict) -> tuple:
        return (g["UserGroupId"], g["Status"], g["Engine"], tuple(sorted(g["UserIds"])), g["ARN"])

    paged_view = sorted(view(g) for g in paged_own)
    unpaged_view = sorted(view(g) for g in unpaged_own)
    assert paged_view == unpaged_view, (
        f"paged records {paged_view!r} differ from unpaged records {unpaged_view!r}"
    )
    assert all(v[1] == "active" and v[3] == (user_id,) for v in paged_view), (
        f"each listed group should be active with exactly the check's user, got {paged_view!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
