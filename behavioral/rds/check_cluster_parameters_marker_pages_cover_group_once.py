"""cluster-parameters-marker-pages-cover-group-once."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameters-marker-pages-cover-group-once"
GROUP = "cluster_parameter_groups"
SERVICES = ["rds"]

_PAGE = 20
_WIDE = 100
_MAX_PAGES = 60


def _family(rds) -> str:
    """The parameter group family of the current default aurora-postgresql version."""
    found = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)
    versions = found["DBEngineVersions"]
    assert versions, "no default aurora-postgresql engine version is offered in this Region"
    return versions[0]["DBParameterGroupFamily"]


def _walk(rds, group: str, size: int) -> list[dict]:
    """Every page of the group's parameters at page size ``size``, following Marker to the end."""
    pages: list[dict] = []
    marker = None
    while True:
        kwargs = {"DBClusterParameterGroupName": group, "MaxRecords": size}
        if marker is not None:
            kwargs["Marker"] = marker
        page = rds.describe_db_cluster_parameters(**kwargs)
        pages.append(page)
        marker = page.get("Marker")
        if not marker:
            return pages
        assert len(pages) < _MAX_PAGES, f"still paging after {len(pages)} pages of {size}"


def _drop_group(rds, group: str) -> None:
    try:
        rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging a cluster parameter group at MaxRecords 20 returns full pages each with a Marker,
    a last page without one, and every parameter exactly once: the same set a page size of 100 gives.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusterParameters.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-behav-cpgpage-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=group,
        DBParameterGroupFamily=_family(rds),
        Description="parameter paging",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_group(rds, group))

    pages = _walk(rds, group, _PAGE)
    assert len(pages) >= 2, f"a fresh group answered {len(pages)} page(s) of {_PAGE}; expected more"
    first = pages[0]
    assert len(first["Parameters"]) == _PAGE, (
        f"the first page held {len(first['Parameters'])} parameters, expected a full {_PAGE}"
    )
    assert first.get("Marker"), f"the first page carried no Marker: {sorted(first)!r}"
    for i, page in enumerate(pages[:-1]):
        assert len(page["Parameters"]) == _PAGE, (
            f"page {i + 1} of {len(pages)} held {len(page['Parameters'])}, expected {_PAGE}"
        )
    last = pages[-1]
    assert "Marker" not in last, f"the last page still carried a Marker: {last.get('Marker')!r}"
    assert 1 <= len(last["Parameters"]) <= _PAGE, (
        f"the last page held {len(last['Parameters'])} parameters, expected 1 to {_PAGE}"
    )

    names = [p["ParameterName"] for page in pages for p in page["Parameters"]]
    repeated = sorted({n for n in names if names.count(n) > 1})
    assert not repeated, f"parameters returned on more than one page: {repeated[:5]!r}"

    wide = [p["ParameterName"] for page in _walk(rds, group, _WIDE) for p in page["Parameters"]]
    assert len(wide) == len(set(wide)), f"page size {_WIDE} repeated a parameter"
    assert set(names) == set(wide), (
        f"pages of {_PAGE} and of {_WIDE} disagree: only small {sorted(set(names) - set(wide))[:5]!r}, "
        f"only wide {sorted(set(wide) - set(names))[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
