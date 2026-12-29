"""list-discoverers-small-pages-concatenate-to-full-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-discoverers-small-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["schemas"]

_SUFFIXES = ("-a", "-b", "-c")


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


def _listed_ids(
    schemas, source_prefix: str, limit: int | None, budget_s: float
) -> tuple[list[str], int]:
    """(every DiscovererId the filtered listing returns in served order, number of pages)."""
    ids: list[str] = []
    pages = 0
    token = None
    deadline = time.monotonic() + budget_s
    while True:
        kwargs = {"SourceArnPrefix": source_prefix}
        if limit is not None:
            kwargs["Limit"] = limit
        if token:
            kwargs["NextToken"] = token
        page = schemas.list_discoverers(**kwargs)
        pages += 1
        if limit is not None:
            assert len(page["Discoverers"]) <= limit, (
                f"a page asked for at most {limit} held {len(page['Discoverers'])} discoverers"
            )
        ids.extend(d["DiscovererId"] for d in page["Discoverers"])
        token = page.get("NextToken")
        if not token:
            return ids, pages
        if time.monotonic() > deadline:
            raise AssertionError(f"listing still paging after {budget_s}s; {len(ids)} ids so far")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDiscoverers read one item per page returns, across its pages, exactly the discoverers
    the full listing holds, each once, so a client paging with NextToken misses none.
    """
    events = ctx.client("events")
    schemas = ctx.client("schemas")
    stem = ctx.unique_name("sim2real-dpage-")
    marker = {"sim2real": CHECK}

    bus_arns = []
    for suffix in _SUFFIXES:
        bus = f"{stem}{suffix}"
        arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
            "EventBusArn"
        ]
        ctx.on_cleanup(
            _teardown(lambda n=bus: events.delete_event_bus(Name=n), "ResourceNotFoundException")
        )
        bus_arns.append(arn)

    created = set()
    for arn in bus_arns:
        disc = schemas.create_discoverer(SourceArn=arn, Description="paging member", Tags=marker)
        did = disc["DiscovererId"]
        ctx.on_cleanup(
            _teardown(lambda i=did: schemas.delete_discoverer(DiscovererId=i), "NotFoundException")
        )
        bus_name = arn.rsplit("/", 1)[-1]
        assert re.fullmatch(rf"events-event-bus-{re.escape(bus_name)}", did), (
            f"the discoverer on bus {bus_name!r} got an id of unexpected form: {did!r}"
        )
        created.add(did)

    first = bus_arns[0]
    assert first.endswith(f"{stem}{_SUFFIXES[0]}"), f"bus ARN has an unexpected form: {first!r}"
    source_prefix = first[: -len(_SUFFIXES[0])]

    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        full, _ = _listed_ids(schemas, source_prefix, None, budget)
        if created <= set(full):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the filtered listing never held all {len(created)} new discoverers; "
                f"it held {len(set(full) & created)} of them"
            )
        time.sleep(2)

    assert set(full) == created, (
        f"the source-prefix filter returned {len(set(full) - created)} discoverer(s) on other buses"
    )
    assert len(full) == len(set(full)), f"the full listing repeated an id: {len(full)} rows"

    paged, pages = _listed_ids(schemas, source_prefix, 1, budget)
    assert pages >= len(created), (
        f"{len(created)} discoverers at one per page came back in {pages} page(s)"
    )
    assert len(paged) == len(set(paged)), (
        f"paging one at a time served {len(paged)} rows for {len(set(paged))} distinct discoverers"
    )
    assert set(paged) == set(full), (
        f"paged listing missed {len(set(full) - set(paged))} and added "
        f"{len(set(paged) - set(full))} discoverer(s) compared with the full listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
