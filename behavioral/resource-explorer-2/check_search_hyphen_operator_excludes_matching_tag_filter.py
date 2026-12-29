"""search-hyphen-operator-excludes-matching-tag-filter."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "search-hyphen-operator-excludes-matching-tag-filter"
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
    """A leading hyphen negates a Search filter: '-tag:k=v' drops only the views carrying that pair,
    and '-tag.key:k' drops every view carrying the key, whatever its value.
    """
    rex = ctx.client("resource-explorer-2")
    _index_ready(ctx, rex)

    group = ctx.unique_name("rex-not-")
    scope = _view(ctx, rex, "sim2real-notscope-", {}, IncludedProperties=[{"Name": "tags"}])
    parts = {p: _view(ctx, rex, f"sim2real-not{p}-", {"rex-set": group, "rex-part": p})
             for p in ("a", "b")}
    unlabelled = _view(ctx, rex, "sim2real-notnone-", {"rex-set": group})
    everyone = set(parts.values()) | {unlabelled}
    in_group = f"tag:rex-set={group}"

    def _found(query):
        return lambda: rex.search(QueryString=query, ViewArn=scope, MaxResults=50)

    _until(ctx, _found(in_group), lambda p: _arns(p) == everyone, _SEARCH_SETTLE_S,
           "the group filter returning all three views")

    pair_out = _until(ctx, _found(f"{in_group} -tag:rex-part=a"),
                      lambda p: parts["b"] in _arns(p) and unlabelled in _arns(p),
                      _SEARCH_SETTLE_S, "the negated pair returning the other views")
    assert parts["a"] not in _arns(pair_out), "'-tag:rex-part=a' still returned the view tagged a"
    assert _arns(pair_out) == {parts["b"], unlabelled}, (
        f"the negated pair returned {len(_arns(pair_out))} views, expected the 2 not tagged a"
    )
    assert pair_out["Count"] == {"TotalResources": 2, "Complete": True}, (
        f"the negated pair counted {pair_out['Count']!r}"
    )

    key_out = _until(ctx, _found(f"{in_group} -tag.key:rex-part"),
                     lambda p: unlabelled in _arns(p), _SEARCH_SETTLE_S,
                     "the negated key returning the view without that key")
    assert _arns(key_out) == {unlabelled}, (
        f"'-tag.key:rex-part' returned {len(_arns(key_out))} views; "
        f"tagged views kept: {sorted(p for p, a in parts.items() if a in _arns(key_out))!r}"
    )
    assert key_out["Count"] == {"TotalResources": 1, "Complete": True}, (
        f"the negated key counted {key_out['Count']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
