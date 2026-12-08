"""engine-default-cluster-parameters-marker-pages-cover-family-once."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "engine-default-cluster-parameters-marker-pages-cover-family-once"
GROUP = "cluster_parameter_groups"
SERVICES = ["rds"]

_PAGE = 20
_WIDE = 100
_MAX_PAGES = 60


def _family(rds) -> str:
    """The parameter group family of the current default aurora-mysql version."""
    found = rds.describe_db_engine_versions(Engine="aurora-mysql", DefaultOnly=True)
    versions = found["DBEngineVersions"]
    assert versions, "no default aurora-mysql engine version is offered in this Region"
    return versions[0]["DBParameterGroupFamily"]


def _walk(rds, family: str, size: int) -> list[dict]:
    """Every EngineDefaults page of ``family`` at ``size``, passing EngineDefaults.Marker back."""
    pages: list[dict] = []
    marker = None
    while True:
        kwargs = {"DBParameterGroupFamily": family, "MaxRecords": size}
        if marker is not None:
            kwargs["Marker"] = marker
        defaults = rds.describe_engine_default_cluster_parameters(**kwargs)["EngineDefaults"]
        assert defaults["DBParameterGroupFamily"] == family, (
            f"asked for {family!r}, the page names {defaults['DBParameterGroupFamily']!r}"
        )
        pages.append(defaults)
        marker = defaults.get("Marker")
        if not marker:
            return pages
        assert len(pages) < _MAX_PAGES, f"still paging after {len(pages)} pages of {size}"


@tags("axis:happy-path", "cap:c2", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Engine default cluster parameters paged at MaxRecords 20 come back as full pages each with an
    EngineDefaults.Marker, a last page without one, and each parameter once, as at page size 100.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeEngineDefaultClusterParameters.html
    """
    rds = ctx.client("rds")
    family = _family(rds)

    pages = _walk(rds, family, _PAGE)
    assert len(pages) >= 2, f"{family!r} answered {len(pages)} page(s) of {_PAGE}; expected more"
    assert pages[0].get("Marker"), f"the first page carried no Marker: {sorted(pages[0])!r}"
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

    wide = [p["ParameterName"] for page in _walk(rds, family, _WIDE) for p in page["Parameters"]]
    assert len(wide) == len(set(wide)), f"page size {_WIDE} repeated a parameter"
    assert set(names) == set(wide), (
        f"pages of {_PAGE} and of {_WIDE} disagree: only small {sorted(set(names) - set(wide))[:5]!r}, "
        f"only wide {sorted(set(wide) - set(names))[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
