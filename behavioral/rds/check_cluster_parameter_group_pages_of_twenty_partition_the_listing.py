"""cluster-parameter-group-pages-of-twenty-partition-the-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameter-group-pages-of-twenty-partition-the-listing"
GROUP = "cluster_parameter_groups"
SERVICES = ["rds"]

_GROUPS = 22
_PAGE = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 60.0))


def _pages(rds, page_size=None) -> list[tuple[list[str], str | None]]:
    """Every page of the account listing as (names, marker), following each returned Marker."""
    pages = []
    marker = None
    for _ in range(30):
        kwargs = {}
        if page_size is not None:
            kwargs["MaxRecords"] = page_size
        if marker:
            kwargs["Marker"] = marker
        resp = rds.describe_db_cluster_parameter_groups(**kwargs)
        names = [g["DBClusterParameterGroupName"] for g in resp["DBClusterParameterGroups"]]
        marker = resp.get("Marker")
        pages.append((names, marker))
        if not marker:
            return pages
    raise AssertionError(f"listing still returned a Marker after {len(pages)} pages")


def _own(names: list[str], prefix: str) -> list[str]:
    return [n for n in names if n.startswith(prefix)]


def _settle(rds, prefix: str, expected: set[str], budget_s: float) -> list[str]:
    """Poll the default-sized listing until the check's own groups are exactly ``expected``."""
    deadline = time.monotonic() + budget_s
    while True:
        own = _own([n for names, _ in _pages(rds) for n in names], prefix)
        if set(own) == expected:
            return own
        if time.monotonic() > deadline:
            raise AssertionError(
                f"listing held {len(set(own) & expected)} of {len(expected)} own groups and "
                f"{len(set(own) - expected)} unexpected ones after {budget_s:.0f}s"
            )
        time.sleep(2)


def _check_paged(rds, prefix: str, expected: set[str], unpaged: list[str]) -> None:
    pages = _pages(rds, _PAGE)
    sizes = [len(names) for names, _ in pages]
    assert len(pages) >= 2, f"{len(expected)} own groups fit {_PAGE}-record pages {sizes!r}"
    assert all(s <= _PAGE for s in sizes), f"a page exceeded MaxRecords={_PAGE}: {sizes!r}"
    assert sizes[0] == _PAGE, f"first page of a longer listing held {sizes[0]} records"
    assert all(m for _, m in pages[:-1]), "a page before the last one carried no Marker"
    assert pages[-1][1] is None, "the last page still carried a Marker"
    paged = _own([n for names, _ in pages for n in names], prefix)
    dups = sorted({n for n in paged if paged.count(n) > 1})
    assert not dups, f"{len(dups)} own groups appeared on more than one page"
    assert set(paged) == expected, (
        f"pages held {len(set(paged) & expected)} of {len(expected)} own groups and "
        f"{len(set(paged) - expected)} others"
    )
    assert sorted(paged) == sorted(unpaged), (
        f"paged own groups ({len(paged)}) differ from the unpaged listing ({len(unpaged)})"
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pages of 20 DB cluster parameter groups, joined, equal the unpaged listing with no group
    twice, before and after one of the check's groups is deleted.
    """
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)
    family = versions["DBEngineVersions"][0]["DBParameterGroupFamily"]
    assert family.startswith("aurora-postgresql"), f"default family was {family!r}"

    prefix = ctx.unique_name("sim2real-cpgpage").rstrip("-")
    names = [f"{prefix}-g{i:02d}" for i in range(_GROUPS)]
    for name in names:
        made = rds.create_db_cluster_parameter_group(
            DBClusterParameterGroupName=name,
            DBParameterGroupFamily=family,
            Description="sim2real paging member",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["DBClusterParameterGroup"]
        ctx.on_cleanup(_teardown(
            lambda n=name: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=n),
            "DBParameterGroupNotFound",
        ))
        assert made["DBClusterParameterGroupName"] == name, (
            f"create returned name {made['DBClusterParameterGroupName']!r}, expected {name!r}"
        )

    expected = set(names)
    unpaged = _settle(rds, prefix, expected, _wait_budget(ctx, 120))
    _check_paged(rds, prefix, expected, unpaged)

    gone = names[0]
    rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=gone)
    remaining = expected - {gone}
    unpaged = _settle(rds, prefix, remaining, _wait_budget(ctx, 120))
    _check_paged(rds, prefix, remaining, unpaged)

    try:
        rds.describe_db_cluster_parameter_groups(DBClusterParameterGroupName=gone)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the deleted group was still described by name")
    assert got[0] == "DBParameterGroupNotFound", f"describing the deleted group gave {got[0]!r}"
    assert gone in got[1], "the not-found message did not name the deleted group"
    template = got[1].replace(gone, "<name>")
    assert template == "DBClusterParameterGroup not found: <name>", (
        f"the not-found message, group name masked, read {template!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
