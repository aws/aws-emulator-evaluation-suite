"""cluster-parameter-group-listing-rejects-out-of-range-page-size."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameter-group-listing-rejects-out-of-range-page-size"
GROUP = "cluster_parameter_groups"
SERVICES = ["rds"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(rds, page_size: int) -> list[str]:
    """Every group name in the listing, read in pages of ``page_size``."""
    names: list[str] = []
    marker = None
    for _ in range(30):
        kwargs = {"MaxRecords": page_size}
        if marker:
            kwargs["Marker"] = marker
        resp = rds.describe_db_cluster_parameter_groups(**kwargs)
        page = resp["DBClusterParameterGroups"]
        assert len(page) <= page_size, f"a page held {len(page)} records, over {page_size}"
        names += [g["DBClusterParameterGroupName"] for g in page]
        marker = resp.get("Marker")
        if not marker:
            return names
    raise AssertionError("listing still returned a Marker after 30 pages")


def _visible(rds, name: str, page_size: int, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while name not in _listed(rds, page_size):
        if time.monotonic() > deadline:
            raise AssertionError(f"own group absent from {page_size}-record pages after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing DB cluster parameter groups accepts MaxRecords 20 and 100 and refuses 19 and 101,
    one past each end of the documented range, with InvalidParameterValue rather than clamping.
    """
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)
    family = versions["DBEngineVersions"][0]["DBParameterGroupFamily"]
    assert family.startswith("aurora-postgresql"), f"default family was {family!r}"

    name = ctx.unique_name("sim2real-cpgbound")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        DBParameterGroupFamily=family,
        Description="sim2real page bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name),
        "DBParameterGroupNotFound",
    ))
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    for size in (20, 100):
        _visible(rds, name, size, budget)

    for size in (19, 101):
        got = _refusal(lambda s=size: rds.describe_db_cluster_parameter_groups(MaxRecords=s))
        assert got == (
            "InvalidParameterValue", f"Invalid value {size} for MaxRecords. Must be between 20 and 100"
        ), f"MaxRecords={size} gave {got!r}"

    _visible(rds, name, 20, budget)
    one = rds.describe_db_cluster_parameter_groups(DBClusterParameterGroupName=name)
    groups = one["DBClusterParameterGroups"]
    assert [g["DBParameterGroupFamily"] for g in groups] == [family], (
        f"after the refusals the group read back as {groups!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
