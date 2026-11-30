"""search-ranks-view-matching-more-keywords-first."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-ranks-view-matching-more-keywords-first"
GROUP = "search"
SERVICES = ["resource-explorer-2"]

# A freshly written view reaches the index asynchronously; this bounds that delivery.
_INDEXING_BUDGET_S = 900.0
_INDEX_STATE_BUDGET_S = 180.0


def _state_of_index(rex) -> str:
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _until(read, accept, budget_s: float, goal: str):
    """Poll read() every 2 s until accept(result); raise quoting the last result on timeout."""
    stop_at = time.monotonic() + budget_s
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"{goal} within {budget_s:.0f}s failed; last seen {seen!r}")
        time.sleep(2.0)


def _with_index(ctx, rex) -> None:
    """Search needs the Region's index: make one only if the Region lacks it, and remove only that."""
    if _state_of_index(rex) in ("ABSENT", "DELETED"):
        made = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _unmake(made=made) -> None:
            try:
                rex.delete_index(Arn=made)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            _until(lambda: _state_of_index(rex), lambda s: s in ("ABSENT", "DELETED"),
                   _INDEX_STATE_BUDGET_S, "index gone")

        ctx.on_cleanup(_unmake)
    _until(lambda: _state_of_index(rex), lambda s: s == "ACTIVE", _INDEX_STATE_BUDGET_S,
           "index ACTIVE")


def _named_view(ctx, rex, name: str, tag_value: str, **options) -> str:
    made = rex.create_view(ViewName=name, Tags={"sim2real": tag_value}, **options)["View"]["ViewArn"]

    def _unmake(made=made) -> None:
        try:
            rex.delete_view(ViewArn=made)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_unmake)
    return made


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Search orders keyword results by relevance: of three views just written, the one whose name
    holds both query keywords is listed first, ahead of the two holding only one of them, though it
    is neither the first nor the last written and its name sorts between theirs.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    _with_index(ctx, rex)

    run_tag = ctx.unique_name("sim2real-rank-")
    first_word = ctx.unique_name("kwa")
    second_word = ctx.unique_name("kwb")
    searcher = _named_view(ctx, rex, ctx.unique_name("sim2real-ranksearch-"), CHECK,
                           IncludedProperties=[{"Name": "tags"}])
    # The two-keyword view is written between the one-keyword views and its name sorts between
    # theirs, so creation, name and ARN order in either direction never put it first.
    early = _named_view(ctx, rex, f"sim2real-aaa-{first_word}", run_tag)
    both = _named_view(ctx, rex, f"sim2real-{first_word}-{second_word}", run_tag)
    late = _named_view(ctx, rex, f"sim2real-zzz-{first_word}", run_tag)
    written = {early, both, late}
    scope = f"tag:sim2real={run_tag}"

    def _arns(query: str) -> list[str]:
        return [r["Arn"] for r in rex.search(QueryString=query, ViewArn=searcher,
                                             MaxResults=10)["Resources"]]

    _until(lambda: set(_arns(scope)), lambda got: got == written, _INDEXING_BUDGET_S,
           "all three views searchable by tag")

    ranked = _until(lambda: _arns(f"{first_word} {second_word} {scope}"),
                    lambda got: set(got) == written, _INDEXING_BUDGET_S,
                    "all three views matched by the keyword query")
    assert len(ranked) == 3 and ranked[0] == both, (
        f"expected the view matching both keywords at position 0 of 3, "
        f"got position {ranked.index(both)} of {len(ranked)}"
    )

    narrowed = _arns(f"{second_word} {scope}")
    assert narrowed == [both], f"the second keyword alone matched {len(narrowed)} views: {narrowed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
