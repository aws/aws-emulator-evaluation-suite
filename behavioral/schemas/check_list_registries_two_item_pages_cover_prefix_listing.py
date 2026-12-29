"""list-registries-two-item-pages-cover-prefix-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-registries-two-item-pages-cover-prefix-listing"
GROUP = "pagination"
SERVICES = ["schemas"]

_MEMBERS = ("north", "south", "east", "west")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _names(
    schemas, prefix: str, limit: int | None, budget_s: float
) -> tuple[list[str], list[int]]:
    """(registry names in served order, rows on each page) for a prefix-filtered listing."""
    names: list[str] = []
    sizes: list[int] = []
    token = None
    deadline = time.monotonic() + budget_s
    while True:
        kwargs = {"RegistryNamePrefix": prefix}
        if limit is not None:
            kwargs["Limit"] = limit
        if token:
            kwargs["NextToken"] = token
        page = schemas.list_registries(**kwargs)
        rows = page["Registries"]
        sizes.append(len(rows))
        if limit is not None:
            assert len(rows) <= limit, f"a page asked for at most {limit} held {len(rows)} registries"
        names.extend(r["RegistryName"] for r in rows)
        token = page.get("NextToken")
        if not token:
            return names, sizes
        if time.monotonic() > deadline:
            raise AssertionError(f"listing still paging after {budget_s}s; {len(names)} names so far")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRegistries read two registries per page yields, over its NextToken chain, the same
    registries as one unpaged prefix listing, none twice, and the chain spans several pages.
    """
    schemas = ctx.client("schemas")
    stem = ctx.unique_name("sim2real-rpage-")

    created = set()
    for member in _MEMBERS:
        name = f"{stem}-{member}"
        schemas.create_registry(
            RegistryName=name, Description="paging member", Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: schemas.delete_registry(RegistryName=n), "NotFoundException")
        )
        created.add(name)

    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        full, _ = _names(schemas, stem, None, budget)
        if created <= set(full):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the prefix listing never held all {len(created)} registries; "
                f"it held {sorted(set(full) & created)!r}"
            )
        time.sleep(2)

    assert set(full) == created, f"the prefix listing held extra names: {sorted(set(full) - created)!r}"
    assert len(full) == len(set(full)), f"the unpaged listing repeated a name: {full!r}"

    paged, sizes = _names(schemas, stem, 2, budget)
    assert len(paged) == len(set(paged)), f"paging two at a time repeated a registry: {paged!r}"
    assert set(paged) == set(full), (
        f"paged listing {sorted(paged)!r} differs from the unpaged listing {sorted(full)!r}"
    )
    # The chain may close with an empty page; every page before the last is full.
    assert all(n == 2 for n in sizes[:-1]) and [n for n in sizes if n] == [2, 2], (
        f"{len(created)} registries at two per page came back as pages of {sizes!r} rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
