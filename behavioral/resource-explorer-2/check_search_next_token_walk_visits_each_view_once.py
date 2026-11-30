"""search-next-token-walk-visits-each-view-once."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-next-token-walk-visits-each-view-once"
GROUP = "search"
SERVICES = ["resource-explorer-2"]

# A freshly written view reaches the index asynchronously; this bounds that delivery.
_INDEXING_BUDGET_S = 900.0
_INDEX_STATE_BUDGET_S = 180.0
_ENTRY_COUNT = 3
_PAGE_LIMIT = 12


def _index_state(rex) -> str:
    """The Region's index state, or ABSENT when Resource Explorer reports none."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _wait_for(read, done, budget_s: float, what: str):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _ensure_local_index(ctx, rex) -> None:
    """Create the Region's index only where none exists, and delete only an index created here."""
    if _index_state(rex) in ("ABSENT", "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _drop_index(arn=arn) -> None:
            try:
                rex.delete_index(Arn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            _wait_for(lambda: _index_state(rex), lambda s: s in ("ABSENT", "DELETED"),
                      _INDEX_STATE_BUDGET_S, "index deletion")

        ctx.on_cleanup(_drop_index)
    _wait_for(lambda: _index_state(rex), lambda s: s == "ACTIVE", _INDEX_STATE_BUDGET_S,
              "an ACTIVE index")


def _make_view(ctx, rex, prefix: str, tag_value: str, **extra) -> str:
    arn = rex.create_view(
        ViewName=ctx.unique_name(prefix), Tags={"sim2real": tag_value}, **extra
    )["View"]["ViewArn"]

    def _drop_view(arn=arn) -> None:
        try:
            rex.delete_view(ViewArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_view)
    return arn


def _walk(rex, query: str, view_arn: str):
    """Follow NextToken from the first page at one result per page; return (arns, pages)."""
    arns: list[str] = []
    pages = []
    token = None
    for _ in range(_PAGE_LIMIT):
        kwargs = {"QueryString": query, "ViewArn": view_arn, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = rex.search(**kwargs)
        pages.append(page)
        arns.extend(r["Arn"] for r in page["Resources"])
        token = page.get("NextToken")
        if not token:
            return arns, pages
    raise AssertionError(f"Search still returned a NextToken after {_PAGE_LIMIT} pages: {arns!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Paging Search one result at a time by NextToken visits every matching view exactly once,
    and only the last page omits NextToken; each page is at most the MaxResults asked for.
    """
    rex = ctx.client("resource-explorer-2")
    _ensure_local_index(ctx, rex)

    run_tag = ctx.unique_name("sim2real-walk-")
    search_view = _make_view(ctx, rex, "sim2real-walksearch-", CHECK,
                             IncludedProperties=[{"Name": "tags"}])
    entries = {_make_view(ctx, rex, "sim2real-walkentry-", run_tag) for _ in range(_ENTRY_COUNT)}
    query = f"tag:sim2real={run_tag}"

    def _full_listing():
        found = rex.search(QueryString=query, ViewArn=search_view, MaxResults=50)
        return {r["Arn"] for r in found["Resources"]}, found

    _, single = _wait_for(_full_listing, lambda got: got[0] == entries,
                               _INDEXING_BUDGET_S, "every tagged view visible to Search")
    assert single["Count"] == {"TotalResources": _ENTRY_COUNT, "Complete": True}, (
        f"a single page holding all {_ENTRY_COUNT} views counted {single['Count']!r}"
    )
    assert "NextToken" not in single, (
        f"a page holding every match still carried NextToken {single.get('NextToken')!r}"
    )

    arns, pages = _wait_for(lambda: _walk(rex, query, search_view),
                            lambda got: set(got[0]) == entries, _INDEXING_BUDGET_S,
                            "a page walk reaching every tagged view")
    assert sorted(arns) == sorted(entries), (
        f"the page walk returned {len(arns)} ARNs for {_ENTRY_COUNT} views; repeats in {arns!r}"
    )
    oversized = [len(p["Resources"]) for p in pages if len(p["Resources"]) > 1]
    assert not oversized, f"MaxResults=1 pages held {oversized!r} resources"
    assert all(p.get("NextToken") for p in pages[:-1]), (
        f"a page before the last had no NextToken; tokens present {[bool(p.get('NextToken')) for p in pages]!r}"
    )
    assert "NextToken" not in pages[-1], "the final page of the walk still carried a NextToken"
    assert all(p["ViewArn"] == search_view for p in pages), (
        f"pages answered for views {sorted({p['ViewArn'] for p in pages})!r}, not the one passed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
