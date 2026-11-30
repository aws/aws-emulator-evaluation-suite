"""list-schedule-groups-small-pages-concatenate-to-unpaged-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedule-groups-small-pages-concatenate-to-unpaged-listing"
GROUP = "pagination"
SERVICES = ["scheduler"]

_GROUPS = 5


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the group is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(sch, prefix: str, page_size: int | None) -> list[list[str]]:
    """Every page of ListScheduleGroups for ``prefix``, as lists of names, following NextToken."""
    pages: list[list[str]] = []
    kwargs: dict = {"NamePrefix": prefix}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    while True:
        resp = sch.list_schedule_groups(**kwargs)
        pages.append([g["Name"] for g in resp["ScheduleGroups"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 50, f"ListScheduleGroups kept returning NextToken after {len(pages)} pages"
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListScheduleGroups paged with MaxResults 1 and 2 returns pages no larger than asked whose
    concatenation is the unpaged listing of the same prefix, with no group twice.
    """
    sch = ctx.client("scheduler")
    prefix = ctx.unique_name("sim2real-grp-pg-") + "-"
    names = {f"{prefix}{i}" for i in range(_GROUPS)}
    for name in sorted(names):
        sch.create_schedule_group(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(
            _teardown(lambda n=name: sch.delete_schedule_group(Name=n), "ResourceNotFoundException")
        )

    # A list read after the creates converges on all of them.
    for _ in range(20):
        unpaged = [n for page in _walk(sch, prefix, None) for n in page]
        if set(unpaged) >= names:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(names), (
        f"the unpaged listing of the prefix holds {sorted(unpaged)!r}, expected {sorted(names)!r}"
    )

    for size in (1, 2):
        pages = _walk(sch, prefix, size)
        oversize = [p for p in pages if len(p) > size]
        assert not oversize, f"MaxResults={size} returned pages of {[len(p) for p in oversize]!r}"
        joined = [n for page in pages for n in page]
        assert len(joined) == len(set(joined)), (
            f"MaxResults={size} returned a group on two pages: {joined!r}"
        )
        assert sorted(joined) == sorted(unpaged), (
            f"MaxResults={size} pages joined to {sorted(joined)!r}, unpaged {sorted(unpaged)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
