"""execute-query-next-token-pages-rows-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-next-token-pages-rows-once"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

_ASSETS = 3


def _settle(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)`` holds; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _settled_then_delete_model(sw, model_id: str) -> None:
    """DeleteAssetModel needs ACTIVE or FAILED, so wait out any propagation first."""
    _settle(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
            lambda s: s in ("ACTIVE", "FAILED"), 20, "model settled before delete")
    sw.delete_asset_model(assetModelId=model_id)


def _remove(call, read, what: str) -> None:
    """Delete, then poll the describe until ResourceNotFoundException."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{what} still readable 25s after its delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteQuery with maxResults=1 hands out at most one matching asset row per page through
    nextToken, never repeating or dropping one, and only the final page carries no token.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sql-model-"),
        assetModelProperties=[{"name": "Speed", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _remove(
        lambda: _settled_then_delete_model(sw, mid),
        lambda: sw.describe_asset_model(assetModelId=mid), "asset model"))
    status = _settle(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                     lambda s: s["state"] in ("ACTIVE", "FAILED"), 180, "model ACTIVE")
    assert status["state"] == "ACTIVE", f"asset model settled in {status!r}"

    names = set()
    for i in range(_ASSETS):
        name = ctx.unique_name(f"sim2real-sql-asset{i}-")
        made = sw.create_asset(assetName=name, assetModelId=model_id, tags={"sim2real": CHECK})
        asset_id = made["assetId"]
        ctx.on_cleanup(lambda aid=asset_id: _remove(
            lambda: sw.delete_asset(assetId=aid),
            lambda: sw.describe_asset(assetId=aid), "asset"))
        state = _settle(lambda aid=asset_id: sw.describe_asset(assetId=aid)["assetStatus"]["state"],
                        lambda s: s in ("ACTIVE", "FAILED"), 180, "asset ACTIVE")
        assert state == "ACTIVE", f"asset {i} settled in {state!r}"
        names.add(name)

    statement = f"SELECT a.asset_name FROM asset a WHERE a.asset_model_id = '{model_id}'"

    def _names(rows):
        return [r["data"][0]["scalarValue"] for r in rows]

    whole = _settle(lambda: sw.execute_query(queryStatement=statement)["rows"],
                    lambda rows: set(_names(rows)) >= names, 180, "every asset row indexed")
    assert sorted(_names(whole)) == sorted(names), f"the unpaged query returned {_names(whole)!r}"

    def _walk():
        """Follow nextToken from the first page; one (row names, carried a token) pair per page."""
        pages, token = [], None
        while len(pages) < 10:
            kwargs = {"queryStatement": statement, "maxResults": 1}
            if token:
                kwargs["nextToken"] = token
            out = sw.execute_query(**kwargs)
            token = out.get("nextToken")
            pages.append((_names(out.get("rows", [])), bool(token)))
            if not token:
                return pages
        raise AssertionError(f"pagination still had a token after {len(pages)} pages: {pages!r}")

    # Paged reads may trail the index like the unpaged one did, so the walk converges too.
    pages = _settle(_walk, lambda ps: {n for rows, _ in ps for n in rows} >= names, 120,
                    "a paged walk covering every asset row")

    paged = [n for rows, _ in pages for n in rows]
    assert all(len(rows) <= 1 for rows, _ in pages), f"a page exceeded maxResults=1: {pages!r}"
    assert len(paged) == len(set(paged)), f"a row appeared on two pages: {pages!r}"
    assert set(paged) == names, f"pages returned {pages!r}, expected {sorted(names)!r}"
    assert [more for _, more in pages] == [True] * (len(pages) - 1) + [False], (
        f"only the final page may lack a token: {pages!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
