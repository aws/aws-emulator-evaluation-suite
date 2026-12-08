"""serverless-cache-snapshots-paged-listing-matches-unpaged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cache-snapshots-paged-listing-matches-unpaged"
GROUP = "pagination"
SERVICES = ["elasticache"]

_SNAPSHOTS = 2


def _drop(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(60.0, min(cap, left / 3))


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; read first, back off from 2 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cache(ec, name: str) -> dict | None:
    try:
        return ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
            return None
        raise


def _snapshot(ec, name: str) -> dict | None:
    try:
        return ec.describe_serverless_cache_snapshots(ServerlessCacheSnapshotName=name)[
            "ServerlessCacheSnapshots"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheSnapshotNotFoundFault":
            return None
        raise


def _delete_cache(ec, name: str, budget_s: float) -> None:
    ec.delete_serverless_cache(ServerlessCacheName=name)
    _until(lambda: _cache(ec, name), lambda c: c is None, f"serverless cache {name} gone", budget_s)


def _delete_snapshot(ec, name: str, budget_s: float) -> None:
    ec.delete_serverless_cache_snapshot(ServerlessCacheSnapshotName=name)
    _until(lambda: _snapshot(ec, name), lambda s: s is None, f"snapshot {name} gone", budget_s)


def _walk(ec, cache: str, **page_args) -> list[list[str]]:
    """Every page of the cache's snapshot listing as names, following NextToken to the end."""
    pages: list[list[str]] = []
    token = None
    while True:
        args = dict(page_args, ServerlessCacheName=cache)
        if token:
            args["NextToken"] = token
        resp = ec.describe_serverless_cache_snapshots(**args)
        pages.append([s["ServerlessCacheSnapshotName"] for s in resp["ServerlessCacheSnapshots"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) <= _SNAPSHOTS + 2, f"NextToken kept coming back after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listing a serverless cache's snapshots one per page returns each snapshot exactly once, the
    same set an unpaged listing returns, and hands out a NextToken until the last snapshot.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    tag = [{"Key": "sim2real", "Value": CHECK}]

    cache = ctx.unique_name("sim2real-sspage-")
    created = ec.create_serverless_cache(
        ServerlessCacheName=cache,
        Engine="valkey",
        MajorEngineVersion="8",
        SubnetIds=net.subnet_ids[:3],
        SecurityGroupIds=[net.security_group_id],
        Tags=tag,
    )["ServerlessCache"]
    ctx.on_cleanup(_drop(lambda: _delete_cache(ec, cache, 900.0), "ServerlessCacheNotFoundFault"))
    assert created["ServerlessCacheName"] == cache, f"create named the cache {created['ServerlessCacheName']!r}"
    _until(lambda: _cache(ec, cache), lambda c: c is not None and c["Status"] == "available",
           f"serverless cache {cache} available", _budget(ctx, 1200.0))

    snaps = []
    for i in range(_SNAPSHOTS):
        snap = f"{cache}-s{i}"
        made = ec.create_serverless_cache_snapshot(
            ServerlessCacheSnapshotName=snap, ServerlessCacheName=cache, Tags=tag,
        )["ServerlessCacheSnapshot"]
        ctx.on_cleanup(_drop(lambda s=snap: _delete_snapshot(ec, s, 600.0),
                             "ServerlessCacheSnapshotNotFoundFault"))
        arn_shape = rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:serverlesscachesnapshot:{re.escape(snap)}"
        assert re.fullmatch(arn_shape, made.get("ARN", "")), (
            f"snapshot create returned ARN {made.get('ARN')!r}, expected the shape {arn_shape!r}"
        )
        # One snapshot of a serverless cache runs at a time, so each finishes before the next.
        _until(lambda s=snap: _snapshot(ec, s), lambda s: s is not None and s["Status"] == "available",
               f"snapshot {snap} available", _budget(ctx, 900.0))
        snaps.append(snap)

    paged = _walk(ec, cache, MaxResults=1)
    sizes = [len(p) for p in paged]
    assert all(n <= 1 for n in sizes), f"pages of MaxResults=1 held {sizes!r} snapshots"
    flat = [n for page in paged for n in page]
    assert sorted(flat) == sorted(snaps), (
        f"the paged walk listed {flat!r} for a cache with snapshots {sorted(snaps)!r}"
    )
    assert len(set(flat)) == len(flat), f"the paged walk listed a snapshot twice: {flat!r}"
    assert sizes[:_SNAPSHOTS] == [1] * _SNAPSHOTS, (
        f"one snapshot per page should fill the first {_SNAPSHOTS} pages, got sizes {sizes!r}"
    )

    unpaged = _walk(ec, cache)
    assert len(unpaged) == 1, f"an unpaged listing of {_SNAPSHOTS} snapshots took {len(unpaged)} pages"
    assert sorted(unpaged[0]) == sorted(flat), (
        f"the unpaged listing {sorted(unpaged[0])!r} differs from the paged walk {sorted(flat)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
