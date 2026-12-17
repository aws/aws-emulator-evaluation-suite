"""query-definition-pages-of-one-concatenate-to-the-full-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-definition-pages-of-one-concatenate-to-the-full-listing"
GROUP = "pagination"
SERVICES = ["cloudwatch"]

_COUNT = 4
_PAGE_SLACK = 5
_LIST_WAIT_S = 90
_ID_SHAPE = re.compile(r"[a-zA-Z0-9-]{1,64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(cw, size: int | None, total: int | None = None) -> list:
    """Each page's Items list, following NextToken until a page carries none; with ``total``
    the unpaged item count, more than ``total // size`` plus slack pages fails as a token loop.
    """
    pages = []
    token = None
    while True:
        kwargs = {} if size is None else {"MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = cw.list_metric_data_query_definitions(**kwargs)
        pages.append(page["Items"])
        token = page.get("NextToken")
        if not token:
            return pages
        if total is not None and size:
            cap = total // size + _PAGE_SLACK
            assert len(pages) < cap, (
                f"MaxResults={size} still carried a NextToken after {len(pages)} pages "
                f"over {total} unpaged items"
            )


def _ids(pages: list) -> list:
    return [item["Id"] for page in pages for item in page]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging the definition list one and two at a time visits each definition once, and the
    pages concatenate to the same summaries an unpaged listing returns for them.
    """
    cw = ctx.client("cloudwatch")
    stem = ctx.unique_name("sim2real-qdef-page-")

    own: list = []
    for n in range(_COUNT):
        made = cw.put_metric_data_query_definition(
            Path=f"{stem}/q{n}", Expression=f"SUM(METRICS()) * {n + 1}", Type="METRIC_MATH",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        def_id = made["Id"]
        assert _ID_SHAPE.fullmatch(def_id), (
            f"create {n} returned an Id of {len(def_id)} characters outside [a-zA-Z0-9-]"
        )
        ctx.on_cleanup(_teardown(
            lambda d=def_id: cw.delete_metric_data_query_definition(Id=d),
            "ResourceNotFoundException",
        ))
        own.append(def_id)
    own_set = set(own)
    assert len(own_set) == _COUNT, f"{_COUNT} creates returned {len(own_set)} distinct Ids"

    deadline = time.monotonic() + min(_LIST_WAIT_S, max(5.0, (ctx.time_left() or _LIST_WAIT_S) - 30))
    while True:
        full_pages = _pages(cw, None)
        total = sum(len(page) for page in full_pages)
        full = {item["Id"]: item for page in full_pages for item in page if item["Id"] in own_set}
        if set(full) == own_set:
            break
        assert time.monotonic() < deadline, (
            f"an unpaged listing held {len(full)} of the {_COUNT} new definitions"
        )
        time.sleep(2)
    assert all(full[i]["Path"].startswith(f"{stem}/q") for i in own), (
        f"unpaged summaries carry paths {sorted(full[i]['Path'] for i in own)!r}"
    )

    for size in (1, 2):
        pages = _pages(cw, size, total)
        oversized = [len(page) for page in pages if len(page) > size]
        assert not oversized, f"MaxResults={size} returned pages of {oversized!r} items"
        visited = _ids(pages)
        repeats = sorted({i for i in visited if visited.count(i) > 1} & own_set)
        assert not repeats, f"MaxResults={size} paging returned {len(repeats)} definition(s) twice"
        paged = {item["Id"]: item for page in pages for item in page if item["Id"] in own_set}
        assert set(paged) == own_set, (
            f"MaxResults={size} paging visited {len(paged)} of the {_COUNT} definitions"
        )
        differing = sorted(i for i in own if paged[i] != full[i])
        assert not differing, (
            f"MaxResults={size} summaries differ from the unpaged ones for {len(differing)} "
            f"definition(s): {[paged[i] for i in differing]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
