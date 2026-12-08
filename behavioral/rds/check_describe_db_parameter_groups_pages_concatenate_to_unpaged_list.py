"""describe-db-parameter-groups-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-db-parameter-groups-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["rds"]

_FAMILY = "mysql8.0"
_OWN_COUNT = 21  # one more than the smallest page RDS accepts, so the listing spans two pages
_PAGE = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the group's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(rds, page_size=None):
    """Every page of DescribeDBParameterGroups, as a list of lists of groups."""
    pages, marker = [], None
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["MaxRecords"] = page_size
        if marker:
            kwargs["Marker"] = marker
        resp = rds.describe_db_parameter_groups(**kwargs)
        pages.append(resp["DBParameterGroups"])
        marker = resp.get("Marker")
        if not marker:
            return pages
        assert len(pages) < 40, f"listing did not end after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pages of DescribeDBParameterGroups at the smallest page size join into the unpaged listing:
    every page holds at most MaxRecords groups, no group appears twice, and each own group is there.
    """
    rds = ctx.client("rds")
    prefix = ctx.unique_name("sim2real-pgpage-").lower()
    arn_re = re.compile(
        rf"^arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:pg:{re.escape(prefix)}-\d\d$"
    )

    own: dict[str, str] = {}
    for i in range(_OWN_COUNT):
        name = f"{prefix}-{i:02d}"
        desc = f"page member {i:02d}"
        resp = rds.create_db_parameter_group(
            DBParameterGroupName=name, DBParameterGroupFamily=_FAMILY, Description=desc,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: rds.delete_db_parameter_group(DBParameterGroupName=n),
            "DBParameterGroupNotFound",
        ))
        group = resp["DBParameterGroup"]
        assert group["DBParameterGroupName"] == name, (
            f"create returned name {group['DBParameterGroupName']!r}, expected {name!r}"
        )
        assert arn_re.match(group["DBParameterGroupArn"]), (
            f"create returned an ARN of unexpected shape for {name!r}"
        )
        own[name] = desc

    # A list after a create may lag: poll the unpaged listing until every own group is present.
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 60 if left else 120.0)
    while True:
        unpaged_pages = _walk(rds)
        unpaged = [g for p in unpaged_pages for g in p]
        seen = {g["DBParameterGroupName"] for g in unpaged}
        if set(own) <= seen:
            break
        assert time.monotonic() < deadline, (
            f"unpaged listing still lacks {sorted(set(own) - seen)!r}"
        )
        time.sleep(2)

    paged_pages = _walk(rds, _PAGE)
    sizes = [len(p) for p in paged_pages]
    assert all(s <= _PAGE for s in sizes), f"a page exceeded MaxRecords={_PAGE}: sizes {sizes!r}"
    assert len(paged_pages) >= 2, (
        f"{len(unpaged)} groups at MaxRecords={_PAGE} came back in {len(paged_pages)} page(s)"
    )
    assert all(sizes[:-1]), f"an empty page carried a marker: sizes {sizes!r}"

    paged = [g for p in paged_pages for g in p]
    names = [g["DBParameterGroupName"] for g in paged]
    dupes = sorted({n for n in names if names.count(n) > 1})
    assert not dupes, f"groups listed on more than one page: {dupes!r}"

    paged_own = {g["DBParameterGroupName"]: g for g in paged if g["DBParameterGroupName"] in own}
    unpaged_own = {g["DBParameterGroupName"]: g for g in unpaged if g["DBParameterGroupName"] in own}
    assert set(paged_own) == set(own), (
        f"paged walk missed own groups {sorted(set(own) - set(paged_own))!r}"
    )
    for name, desc in own.items():
        got = paged_own[name]
        assert (got["DBParameterGroupFamily"], got["Description"]) == (_FAMILY, desc), (
            f"paged entry for {name!r} is {got['DBParameterGroupFamily']!r}/{got['Description']!r}"
        )
        assert got == unpaged_own[name], (
            f"paged and unpaged entries for {name!r} differ: {got!r} vs {unpaged_own[name]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
