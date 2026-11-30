"""search-next-token-walks-every-page-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-next-token-walks-every-page-once"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_MARK = "sim2real-page-walk"
_COUNT = 4
_VISIBLE_WITHIN_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _expression(run_id: str) -> dict:
    return {"Filters": [{"Name": f"Tags.{_MARK}", "Operator": "Equals", "Value": run_id}]}


def _one_page(sm, run_id: str, size: int, token: str | None) -> dict:
    kwargs = {
        "Resource": "Experiment",
        "SearchExpression": _expression(run_id),
        "SortBy": "ExperimentName",
        "SortOrder": "Ascending",
        "MaxResults": size,
    }
    if token is not None:
        kwargs["NextToken"] = token
    return sm.search(**kwargs)


def _names(page: dict) -> list[str]:
    return [r["Experiment"]["ExperimentName"] for r in page["Results"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Search at MaxResults=1 hands back a NextToken per page until the last page, which has none;
    the pages together hold every match exactly once, in the requested sort order.
    """
    sm = ctx.client("sagemaker")
    run_id = ctx.unique_name("pw-")
    # Created out of name order, so an answer in creation order is not the sorted one.
    names = [f"{run_id}-e{i}" for i in range(_COUNT)]
    for name in (names[2], names[0], names[3], names[1]):
        sm.create_experiment(
            ExperimentName=name,
            Tags=[{"Key": _MARK, "Value": run_id}, {"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: sm.delete_experiment(ExperimentName=n), "ResourceNotFound")
        )

    # The search index catches up with new experiments after a delay; wait for all of them.
    deadline = time.monotonic() + _VISIBLE_WITHIN_S
    while True:
        full = _names(_one_page(sm, run_id, 100, None))
        if sorted(full) == names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"Search listed {sorted(full)!r} after {_VISIBLE_WITHIN_S}s, expected {names!r}"
            )
        time.sleep(2)

    pages: list[list[str]] = []
    token = None
    while True:
        page = _one_page(sm, run_id, 1, token)
        pages.append(_names(page))
        token = page.get("NextToken")
        if not token:
            break
        assert len(pages) <= _COUNT, (
            f"Search still returned a NextToken after {len(pages)} pages of one result for "
            f"{_COUNT} matches; pages so far {pages!r}"
        )

    for i, got in enumerate(pages):
        assert len(got) <= 1, f"page {i} held {len(got)} results at MaxResults=1: {got!r}"
    walked = [n for got in pages for n in got]
    assert len(walked) == len(set(walked)), f"a match repeated across pages: {walked!r}"
    assert walked == names, (
        f"the pages joined in order are {walked!r}, expected every match once in ascending "
        f"name order {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
