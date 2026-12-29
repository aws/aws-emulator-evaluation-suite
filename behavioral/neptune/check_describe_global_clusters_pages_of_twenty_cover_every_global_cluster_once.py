"""describe-global-clusters-pages-of-twenty-cover-every-global-cluster-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-global-clusters-pages-of-twenty-cover-every-global-cluster-once"
GROUP = "pagination"
SERVICES = ["neptune"]

_COUNT = 21  # one more than the smallest page DescribeGlobalClusters accepts
_PAGE = 20


def _left(ctx, fallback: float = 1500.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _pages(neptune, ctx, max_records: int | None) -> list[list[str]]:
    """Every page of the listing as identifier lists, following Marker until none is returned."""
    pages: list[list[str]] = []
    marker = None
    while True:
        args = {}
        if max_records is not None:
            args["MaxRecords"] = max_records
        if marker:
            args["Marker"] = marker
        resp = neptune.describe_global_clusters(**args)
        pages.append([g["GlobalClusterIdentifier"] for g in resp["GlobalClusters"]])
        marker = resp.get("Marker")
        if not marker:
            return pages
        if _left(ctx) < 60:
            raise AssertionError(f"listing still paging after {len(pages)} pages")


def _statuses(neptune, ctx, own: set[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    marker = None
    while True:
        resp = neptune.describe_global_clusters(**({"Marker": marker} if marker else {}))
        for g in resp["GlobalClusters"]:
            if g["GlobalClusterIdentifier"] in own:
                out[g["GlobalClusterIdentifier"]] = g["Status"]
        marker = resp.get("Marker")
        if not marker:
            return out
        if _left(ctx) < 60:
            raise AssertionError("status listing still paging when the budget ran out")


def _drop(neptune, ident: str, ctx) -> None:
    """Delete one global cluster, waiting while it is still being created."""
    deadline = time.monotonic() + max(30.0, min(600.0, _left(ctx) - 30))
    delay = 2.0
    while True:
        try:
            neptune.delete_global_cluster(GlobalClusterIdentifier=ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "GlobalClusterNotFoundFault":
                return
            if code != "InvalidGlobalClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _await_gone(neptune, ctx, own: set[str]) -> None:
    """Runs after every delete: page the listing until none of the check's global clusters remain."""
    deadline = time.monotonic() + max(30.0, min(600.0, _left(ctx) - 20))
    delay = 2.0
    while True:
        left = _statuses(neptune, ctx, own)
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} global cluster(s) still listed after delete: {left!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With 21 global clusters, DescribeGlobalClusters at MaxRecords 20 returns full pages of 20 and a
    shorter last page that together hold each of them exactly once, as the unpaged listing does.
    """
    neptune = ctx.client("neptune")
    base = ctx.unique_name("sim2real-np-gpg-")
    own = {f"{base}-{i:02d}" for i in range(_COUNT)}
    ctx.on_cleanup(lambda ids=frozenset(own): _await_gone(neptune, ctx, set(ids)))

    for ident in sorted(own):
        neptune.create_global_cluster(
            GlobalClusterIdentifier=ident,
            Engine="neptune",
            DeletionProtection=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda i=ident: _drop(neptune, i, ctx))

    deadline = time.monotonic() + max(60.0, min(900.0, _left(ctx) - 300))
    while True:
        seen = _statuses(neptune, ctx, own)
        if len(seen) == _COUNT and all(s == "available" for s in seen.values()):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"global clusters never all available: {sorted(seen.items())!r}")
        time.sleep(2)

    paged = _pages(neptune, ctx, _PAGE)
    flat = [i for p in paged for i in p]
    sizes = [len(p) for p in paged]
    assert len(paged) >= 2, f"{_COUNT} global clusters fit one page of {_PAGE}: sizes {sizes!r}"
    assert all(n == _PAGE for n in sizes[:-1]), (
        f"every page but the last should hold exactly MaxRecords={_PAGE}: sizes {sizes!r}"
    )
    assert sizes[-1] <= _PAGE, f"last page held more than MaxRecords={_PAGE}: sizes {sizes!r}"
    repeated = sorted(i for i in own if flat.count(i) != 1)
    assert not repeated, f"own global clusters not listed exactly once across pages: {repeated!r}"

    whole = [i for p in _pages(neptune, ctx, None) for i in p]
    assert own <= set(whole), f"unpaged listing lacks {sorted(own - set(whole))!r}"
    twice = sorted(i for i in own if whole.count(i) != 1)
    assert not twice, f"own global clusters not listed exactly once unpaged: {twice!r}"
    assert set(flat) & own == set(whole) & own, (
        f"pages and the unpaged listing disagree on own global clusters: paged-only "
        f"{sorted((set(flat) - set(whole)) & own)!r}, unpaged-only {sorted((set(whole) - set(flat)) & own)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
