"""execute-query-next-token-bound-to-its-statement-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-next-token-bound-to-its-statement-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]


def _settle(read, accept, what, budget_s=180.0):
    """Poll ``read`` until ``accept`` is true of it; time out naming ``what``."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not seen within {budget_s}s; last {value!r}")
        time.sleep(2)


def _refused(call):
    """The (code, message) pair ``call`` was refused with; raises when it is accepted."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _remove_asset(sw, asset_id):
    """DeleteAsset, then wait for not-found so the model's delete is not refused."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + 50
    while time.monotonic() < stop:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("asset still describable 50s after its delete")


def _remove_model(sw, model_id):
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nextToken ExecuteQuery issued for one statement is refused when sent with a different
    statement, and still returns the next page when sent with the statement that issued it.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_ExecuteQuery.html
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tokq-model-"),
        assetModelProperties=[{"name": "Flow", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _remove_model(sw, mid))
    state = _settle(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model ACTIVE",
    )
    assert state == "ACTIVE", f"asset model ended {state!r}, expected 'ACTIVE'"

    names = {}
    for n in range(2):
        name = ctx.unique_name(f"sim2real-tokq-{n}-")
        asset_id = sw.create_asset(assetName=name, assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
        ctx.on_cleanup(lambda aid=asset_id: _remove_asset(sw, aid))
        names[asset_id] = name
    for asset_id in names:
        state = _settle(
            lambda aid=asset_id: sw.describe_asset(assetId=aid)["assetStatus"]["state"],
            lambda s: s in ("ACTIVE", "FAILED"),
            "asset ACTIVE",
        )
        assert state == "ACTIVE", f"asset ended {state!r}, expected 'ACTIVE'"

    by_id = f"SELECT a.asset_id FROM asset a WHERE a.asset_model_id = '{model_id}'"
    by_name = f"SELECT a.asset_name FROM asset a WHERE a.asset_model_id = '{model_id}'"
    _settle(
        lambda: sw.execute_query(queryStatement=by_id)["rows"],
        lambda rows: len(rows) == 2,
        "both assets visible to ExecuteQuery",
    )
    # A paged read can trail the unpaged one: the first one-row page is re-read until it carries a
    # nextToken for the second asset.
    first = _settle(
        lambda: sw.execute_query(queryStatement=by_id, maxResults=1),
        lambda page: len(page["rows"]) == 1 and bool(page.get("nextToken")),
        "a first one-row page with a nextToken",
    )
    token = first.get("nextToken")
    assert len(first["rows"]) == 1 and token, (
        f"first page held {len(first['rows'])} rows and nextToken present={bool(token)}; expected 1 and True"
    )
    first_id = first["rows"][0]["data"][0]["scalarValue"]

    got = _refused(lambda: sw.execute_query(queryStatement=by_name, maxResults=1, nextToken=token))
    assert got == ("InvalidRequestException", "Invalid pagination token encountered"), (
        f"a token replayed with another statement was answered {got!r}"
    )

    other = sw.execute_query(queryStatement=by_name)
    assert sorted(r["data"][0]["scalarValue"] for r in other["rows"]) == sorted(names.values()), (
        f"the second statement on its own returned {len(other['rows'])} rows, expected both asset names"
    )

    second = sw.execute_query(queryStatement=by_id, maxResults=1, nextToken=token)
    ids = [r["data"][0]["scalarValue"] for r in second["rows"]]
    assert len(ids) == 1 and ids[0] in names and ids[0] != first_id, (
        f"the issuing statement resumed with {len(ids)} row(s), repeated first row={first_id in ids}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
