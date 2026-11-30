"""search-unissued-next-token-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-unissued-next-token-rejected"
GROUP = "search"
SERVICES = ["resource-explorer-2"]

# A freshly written view reaches the index asynchronously; this bounds that delivery.
_INDEXING_BUDGET_S = 900.0
_INDEX_STATE_BUDGET_S = 180.0
# Well within NextToken's modelled length, and never minted by Search.
_FORGED_TOKEN = "bm90LWEtdG9rZW4tc2VhcmNoLWV2ZXItaXNzdWVk"


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"Search accepted a NextToken it never issued and answered {answer!r}")


def _index_state(rex) -> str:
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _poll(read, ready, budget_s: float, label: str):
    """Repeat read() until ready(result); a spent budget raises with the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last {got!r}")
        time.sleep(2.0)


def _index_for_region(ctx, rex) -> None:
    """Use the Region's index; one created here is deleted again, one found here is left alone."""
    if _index_state(rex) in ("ABSENT", "DELETED"):
        index_arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _remove(index_arn=index_arn) -> None:
            try:
                rex.delete_index(Arn=index_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            _poll(lambda: _index_state(rex), lambda s: s in ("ABSENT", "DELETED"),
                  _INDEX_STATE_BUDGET_S, "index removal")

        ctx.on_cleanup(_remove)
    _poll(lambda: _index_state(rex), lambda s: s == "ACTIVE", _INDEX_STATE_BUDGET_S,
          "index activation")


def _view(ctx, rex, label: str, tag_value: str, **options) -> str:
    view_arn = rex.create_view(
        ViewName=ctx.unique_name(label), Tags={"sim2real": tag_value}, **options
    )["View"]["ViewArn"]

    def _remove(view_arn=view_arn) -> None:
        try:
            rex.delete_view(ViewArn=view_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove)
    return view_arn


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Search refuses a NextToken it never issued with ValidationException, while the token it
    did issue for the same query still resumes the listing at the second match.
    """
    rex = ctx.client("resource-explorer-2")
    _index_for_region(ctx, rex)

    marker = ctx.unique_name("sim2real-tok-")
    searcher = _view(ctx, rex, "sim2real-toksearch-", CHECK, IncludedProperties=[{"Name": "tags"}])
    matches = {_view(ctx, rex, "sim2real-tokentry-", marker) for _ in range(2)}
    query = f"tag:sim2real={marker}"

    def _search(**paging):
        return rex.search(QueryString=query, ViewArn=searcher, **paging)

    _poll(lambda: {r["Arn"] for r in _search(MaxResults=10)["Resources"]},
          lambda arns: arns == matches, _INDEXING_BUDGET_S, "both tagged views searchable")

    def _resumed():
        first = _search(MaxResults=1)
        token = first.get("NextToken")
        if not token:
            return None
        rest = _search(MaxResults=1, NextToken=token)
        return first, token, rest

    first, issued, rest = _poll(_resumed, lambda got: got is not None and got[2]["Resources"],
                                _INDEXING_BUDGET_S, "a first page with a NextToken that resumes")
    head = {r["Arn"] for r in first["Resources"]}
    tail = {r["Arn"] for r in rest["Resources"]}
    assert head | tail == matches and not head & tail, (
        f"the issued token resumed at {sorted(tail)!r} after {sorted(head)!r}"
    )

    code, message = _refusal(lambda: _search(MaxResults=1, NextToken=_FORGED_TOKEN))
    assert code == "ValidationException", (
        f"a forged NextToken was refused with {code!r}, expected 'ValidationException'"
    )
    expected = "The specified value for NextToken isn't valid."
    assert message == expected, (
        f"a forged NextToken was refused with message {message!r}, expected {expected!r}"
    )

    again = _search(MaxResults=1, NextToken=issued)
    assert {r["Arn"] for r in again["Resources"]} == tail, (
        f"after the refusal, the issued token resumed at {again['Resources']!r}, not {sorted(tail)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
