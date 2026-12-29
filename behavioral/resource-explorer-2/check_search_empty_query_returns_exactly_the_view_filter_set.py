"""search-empty-query-returns-exactly-the-view-filter-set."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-empty-query-returns-exactly-the-view-filter-set"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Search with an empty QueryString returns exactly the resources the view's filter admits:
    every tagged member, none of an indexed sibling the filter leaves out, and a complete count.
    """
    rex = ctx.client("resource-explorer-2")
    _index_ready(ctx, rex)

    members_tag = ctx.unique_name("rex-eq-")
    outside_tag = f"{members_tag}-out"
    scoped = _view(ctx, rex, "sim2real-eqscope-", {}, IncludedProperties=[{"Name": "tags"}],
                   Filters={"FilterString": f"tag:rex-set={members_tag}"})
    wide = _view(ctx, rex, "sim2real-eqwide-", {}, IncludedProperties=[{"Name": "tags"}])
    members = {_view(ctx, rex, "sim2real-eqin-", {"rex-set": members_tag}) for _ in range(2)}
    outsider = _view(ctx, rex, "sim2real-eqout-", {"rex-set": outside_tag})

    # The unfiltered view sees the sibling too, so its absence below is the filter, not indexing.
    _until(ctx,
           lambda: _arns(rex.search(QueryString=f"tag:rex-set={members_tag},rex-set={outside_tag}",
                                    ViewArn=wide, MaxResults=50)),
           lambda got: got == members | {outsider}, _SEARCH_SETTLE_S,
           "the unfiltered view returning the members and the sibling")

    page = _until(ctx, lambda: rex.search(QueryString="", ViewArn=scoped, MaxResults=50),
                  lambda p: members <= _arns(p), _SEARCH_SETTLE_S,
                  "the filtered view returning every member")
    got = _arns(page)
    assert outsider not in got, "an empty query through the filtered view returned the sibling it excludes"
    assert got == members, f"an empty query returned {len(got)} resources for {len(members)} members"
    assert page["Count"] == {"TotalResources": len(members), "Complete": True}, (
        f"an empty query over {len(members)} admitted views counted {page['Count']!r}"
    )
    assert "NextToken" not in page, "a page holding every admitted view still carried NextToken"
    assert page["ViewArn"] == scoped, "Search answered for a view other than the one passed"
    kinds = sorted({r["ResourceType"] for r in page["Resources"]})
    assert kinds == ["resource-explorer-2:view"], f"admitted resources had types {kinds!r}"

    listed = _until(ctx, lambda: rex.list_resources(ViewArn=scoped, MaxResults=50),
                    lambda p: members <= _arns(p), _SEARCH_SETTLE_S,
                    "ListResources through the filtered view returning every member")
    assert _arns(listed) == members, (
        f"ListResources through the filtered view returned {len(_arns(listed))} resources "
        f"for {len(members)} members; sibling included: {outsider in _arns(listed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
