"""search-query-string-over-1280-characters-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-query-string-over-1280-characters-rejected"
GROUP = "search"
SERVICES = ["resource-explorer-2"]

# New views reach the Region's index asynchronously; this bounds how long a read waits for them.
_SEARCH_SETTLE_S = 600.0
_INDEX_SETTLE_S = 180.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _region_index(rex) -> str:
    """State of this Region's index; NONE where Resource Explorer has no index here."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NONE"
        raise


def _until(ctx, read, ok, cap_s: float, label: str):
    """Re-read until ok(value) holds, capped by the check's remaining time; raise on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 45.0))
    stop = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {cap:.0f}s, last read {value!r}")
        time.sleep(2.0)


def _index_ready(ctx, rex) -> None:
    """Create a local index when the Region has none; only an index made here is removed."""
    if _region_index(rex) in ("NONE", "DELETED"):
        made = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _remove(arn=made) -> None:
            try:
                rex.delete_index(Arn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            _until(ctx, lambda: _region_index(rex), lambda s: s in ("NONE", "DELETED"),
                   _INDEX_SETTLE_S, "index removal")

        ctx.on_cleanup(_remove)
        index_form = (rf"arn:aws[a-z-]*:resource-explorer-2:{re.escape(ctx.region)}:"
                      rf"{re.escape(ctx.account)}:index/{_UUID}")
        assert re.fullmatch(index_form, made), (
            "CreateIndex returned an Arn not of the form "
            "arn:<partition>:resource-explorer-2:<region>:<account>:index/<uuid>"
        )
    _until(ctx, lambda: _region_index(rex), lambda s: s == "ACTIVE", _INDEX_SETTLE_S,
           "index ACTIVE")


def _view(ctx, rex, prefix: str, labels: dict, **params) -> str:
    name = ctx.unique_name(prefix)
    arn = rex.create_view(ViewName=name,
                          Tags={"sim2real": CHECK, **labels}, **params)["View"]["ViewArn"]

    def _drop(view_arn=arn) -> None:
        try:
            rex.delete_view(ViewArn=view_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    view_form = (rf"arn:aws[a-z-]*:resource-explorer-2:{re.escape(ctx.region)}:"
                 rf"{re.escape(ctx.account)}:view/{re.escape(name)}/{_UUID}")
    assert re.fullmatch(view_form, arn), (
        "CreateView returned a ViewArn not of the form "
        "arn:<partition>:resource-explorer-2:<region>:<account>:view/<name sent>/<uuid>"
    )
    return arn


def _arns(page) -> set:
    return {r["Arn"] for r in page["Resources"]}


def _refusal(fn):
    """(code, message) of the refusal fn draws; an unexpected success raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _query_of(term: str, size: int) -> str:
    """term repeated, which ANDs with itself, joined by blanks and widened to size characters."""
    repeats = (size + 1) // (len(term) + 1)
    terms = [term] * repeats
    gap = size - len(" ".join(terms))
    return term + " " * (gap + 1) + " ".join(terms[1:])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Search accepts a QueryString of exactly 1280 characters and answers its filter, and refuses
    one of 1281 characters with ValidationException, then answers the 1280 one again.
    """
    rex = ctx.client("resource-explorer-2")
    _index_ready(ctx, rex)

    members_tag = ctx.unique_name("rex-ql-")
    scope = _view(ctx, rex, "sim2real-qlscope-", {}, IncludedProperties=[{"Name": "tags"}])
    members = {_view(ctx, rex, "sim2real-qlin-", {"rex-set": members_tag}) for _ in range(2)}
    base = f"tag:rex-set={members_tag}"
    at_limit = _query_of(base, 1280)
    past_limit = _query_of(base, 1281)
    assert (len(at_limit), len(past_limit)) == (1280, 1281), "query lengths were built wrong"

    page = _until(ctx, lambda: rex.search(QueryString=at_limit, ViewArn=scope, MaxResults=50),
                  lambda p: _arns(p) == members, _SEARCH_SETTLE_S,
                  "a 1280-character query returning the tagged views")
    assert page["Count"] == {"TotalResources": len(members), "Complete": True}, (
        f"the 1280-character query counted {page['Count']!r}"
    )

    refused = _refusal(lambda: rex.search(QueryString=past_limit, ViewArn=scope, MaxResults=50))
    expected = ("ValidationException", "Invalid request body")
    assert refused == expected, f"a 1281-character QueryString drew {refused!r}, not {expected!r}"

    again = _until(ctx, lambda: rex.search(QueryString=at_limit, ViewArn=scope, MaxResults=50),
                   lambda p: members <= _arns(p), _SEARCH_SETTLE_S,
                   "the 1280-character query answering again after the refusal")
    assert _arns(again) == members, (
        f"after the refusal the 1280-character query returned {len(_arns(again))} of "
        f"{len(members)} views"
    )
    assert again["ViewArn"] == scope, "Search answered for a view other than the one passed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
