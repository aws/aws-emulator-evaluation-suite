"""list-pools-single-item-pages-cover-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-pools-single-item-pages-cover-the-unpaged-list'
GROUP = 'pagination'
SERVICES = ['credentialbroker-control']

_POOLS = 3


def _teardown(undo, *not_found: str):
    """Run ``undo``, treating only the given not-found codes as success."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _ready(cb, pool_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] in ("READY", "FAILED"):
            return pool
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {pool_id!r} still {pool['status']!r}")
        time.sleep(2)


def _drop_pool(cb, pool_id: str, budget_s: float) -> None:
    _ready(cb, pool_id, budget_s)
    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {pool_id!r} not gone {budget_s:.0f}s after delete")
        time.sleep(2)


def _walk(cb, prefix: str, page_size):
    """Every page ListCredentialProviderPools returns for ``prefix``, following nextToken."""
    pages, token = [], None
    while True:
        kw = {"nameContains": prefix}
        if page_size is not None:
            kw["maxResults"] = page_size
        if token:
            kw["nextToken"] = token
        page = cb.list_credential_provider_pools(**kw)
        pages.append([item["credentialProviderPoolId"] for item in page["items"]])
        token = page.get("nextToken")
        if not token:
            return pages
        if len(pages) > 20:
            raise AssertionError(f"listing {prefix!r} still issuing tokens after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCredentialProviderPools paged one pool at a time returns each pool exactly once, and the
    pages together hold the same pools as the listing without a page size.
    """
    cb = ctx.client("credentialbroker-control")
    prefix = ctx.unique_name("sim2real-cbpage-")

    own = set()
    for i in range(_POOLS):
        made = cb.create_credential_provider_pool(name=f"{prefix}-{i}", tags={"sim2real": CHECK})
        pool_id = made["credentialProviderPoolId"]
        ctx.on_cleanup(_teardown(
            lambda p=pool_id: _drop_pool(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
        ))
        assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id has unexpected shape: {pool_id!r}"
        own.add(pool_id)
    assert len(own) == _POOLS, f"{_POOLS} creates returned {len(own)} distinct pool ids"
    for pool_id in sorted(own):
        state = _ready(cb, pool_id, _budget(ctx, 240))["status"]
        assert state == "READY", f"pool settled as {state!r}"

    # The listing may trail the creates; poll the unpaged view until it holds all three pools.
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        whole = [pid for page in _walk(cb, prefix, None) for pid in page]
        if set(whole) == own:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"unpaged listing holds {len(set(whole) & own)} of {_POOLS} own pools "
                f"and {len(set(whole) - own)} others"
            )
        time.sleep(2)
    assert len(whole) == len(set(whole)), f"unpaged listing repeats a pool: {len(whole)} entries"

    pages = _walk(cb, prefix, 1)
    assert all(len(page) <= 1 for page in pages), (
        f"maxResults=1 returned page sizes {[len(p) for p in pages]!r}"
    )
    flat = [pid for page in pages for pid in page]
    assert len(flat) == len(set(flat)), (
        f"single-item pages returned {len(flat)} entries for {len(set(flat))} distinct pools"
    )
    assert set(flat) == set(whole), (
        f"paged listing holds {len(set(flat) & own)} own pools and {len(set(flat) - own)} others; "
        f"unpaged holds {_POOLS}"
    )
    assert len(pages) >= _POOLS, f"three pools fit in {len(pages)} single-item pages"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
