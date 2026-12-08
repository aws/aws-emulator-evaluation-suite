"""cache-parameter-groups-paged-listing-matches-unpaged."""
from __future__ import annotations

from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-groups-paged-listing-matches-unpaged"
GROUP = "pagination"
SERVICES = ["elasticache"]

# MaxRecords is documented as at least 20, so 21 groups of the check's own always span two pages.
_PAGE = 20
_OWN = _PAGE + 1


def _drop(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _walk(ec, **page_args) -> list[list[str]]:
    """Every page of DescribeCacheParameterGroups as a list of names, following Marker to the end."""
    pages: list[list[str]] = []
    marker = None
    while True:
        args = dict(page_args)
        if marker:
            args["Marker"] = marker
        resp = ec.describe_cache_parameter_groups(**args)
        pages.append([g["CacheParameterGroupName"] for g in resp["CacheParameterGroups"]])
        marker = resp.get("Marker")
        if not marker:
            return pages
        assert len(pages) < 50, f"Marker kept coming back after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging DescribeCacheParameterGroups at its minimum page size lists each of the caller's
    groups exactly once, the same set an unpaged listing returns, with no page over the limit.
    """
    ec = ctx.client("elasticache")
    stem = ctx.unique_name("sim2real-pgpage-")
    own = [f"{stem}-g{i:02d}" for i in range(_OWN)]
    for name in own:
        ec.create_cache_parameter_group(
            CacheParameterGroupName=name,
            CacheParameterGroupFamily="redis7",
            Description="page walk member",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _drop(lambda n=name: ec.delete_cache_parameter_group(CacheParameterGroupName=n),
                  "CacheParameterGroupNotFound")
        )

    paged = _walk(ec, MaxRecords=_PAGE)
    oversized = [len(p) for p in paged if len(p) > _PAGE]
    assert not oversized, f"pages of {oversized!r} groups exceed MaxRecords={_PAGE}"
    assert len(paged) >= 2, (
        f"{_OWN} groups of the caller's own fit on {len(paged)} page(s) of MaxRecords={_PAGE}"
    )
    assert all(paged[:-1]), f"a page before the last came back empty: sizes {[len(p) for p in paged]!r}"

    own_set = set(own)
    paged_own = Counter(n for page in paged for n in page if n in own_set)
    twice = sorted(n for n, c in paged_own.items() if c > 1)
    assert not twice, f"the paged walk listed {len(twice)} of the caller's groups more than once"
    missing = sorted(own_set - set(paged_own))
    assert not missing, f"the paged walk never listed {len(missing)} of {_OWN} groups: {missing!r}"

    unpaged = [n for page in _walk(ec) for n in page]
    unpaged_own = Counter(n for n in unpaged if n in own_set)
    assert unpaged_own == paged_own, (
        f"the unpaged listing holds {sorted(unpaged_own.items())!r} of the caller's groups, the paged "
        f"walk {sorted(paged_own.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
