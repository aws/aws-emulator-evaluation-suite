"""value-history-pages-follow-next-token-to-last-page."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "value-history-pages-follow-next-token-to-last-page"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

_POINTS = 5
_PAGE = 2
_STEP_S = 6
_ID_SHAPE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _asset_gone(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)

    def missing():
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _await(missing, bool, "asset deletion")


def _sensor_asset(ctx, sw):
    """An ACTIVE asset with one DOUBLE measurement; returns (asset id, property id)."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pager-model-"),
        assetModelProperties=[
            {"name": "FlowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    assert _ID_SHAPE.fullmatch(model_id), f"CreateAssetModel gave a non-UUID id {model_id!r}"
    model = _await(lambda: sw.describe_asset_model(assetModelId=model_id),
                   lambda m: m["assetModelStatus"]["state"] == "ACTIVE",
                   "asset model activation")
    prop_id = model["assetModelProperties"][0]["id"]
    assert _ID_SHAPE.fullmatch(prop_id), f"the model listed a non-UUID property id {prop_id!r}"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-pager-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_teardown(lambda: _asset_gone(sw, asset_id), "ResourceNotFoundException"))
    assert _ID_SHAPE.fullmatch(asset_id), f"CreateAsset gave a non-UUID id {asset_id!r}"
    _await(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"],
           lambda st: st["state"] == "ACTIVE", "asset activation")
    return asset_id, prop_id


def _walk(sw, query: dict) -> list[list[tuple[int, float]]]:
    """Every page of a history read, following nextToken until a page carries none."""
    pages: list[list[tuple[int, float]]] = []
    token = None
    while True:
        args = dict(query, maxResults=_PAGE)
        if token is not None:
            args["nextToken"] = token
        resp = sw.get_asset_property_value_history(**args)
        pages.append([(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"])
                      for v in resp["assetPropertyValueHistory"]])
        token = resp.get("nextToken")
        if token is None:
            return pages
        assert len(pages) <= _POINTS, f"pagination never ended; pages so far {pages!r}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following nextToken through GetAssetPropertyValueHistory yields full pages of maxResults
    points in either timeOrdering, then a last page with no token, together holding every point
    once in order.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)

    first = int(time.time()) - 600
    stamps = [first + i * _STEP_S for i in range(_POINTS)]
    readings = [round(12.5 + 3.25 * i, 2) for i in range(_POINTS)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": readings[i]},
             "timestamp": {"timeInSeconds": stamps[i], "offsetInNanos": 0},
             "quality": "GOOD"}
            for i in range(_POINTS)
        ],
    }])
    assert put["errorEntries"] == [], f"ingestion refused entries: {put['errorEntries']!r}"

    query = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "startDate": datetime.fromtimestamp(first - 30, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(stamps[-1] + 30, tz=timezone.utc),
    }
    _await(lambda: sw.get_asset_property_value_history(**query)["assetPropertyValueHistory"],
           lambda h: len(h) >= _POINTS, "all ingested points becoming readable")
    expected = list(zip(stamps, readings))

    ascending = _walk(sw, dict(query, timeOrdering="ASCENDING"))
    sizes = [len(p) for p in ascending]
    assert sizes == [2, 2, 1], (
        f"ascending pages of maxResults={_PAGE} over {_POINTS} points had sizes {sizes!r}, "
        f"expected [2, 2, 1]"
    )
    flat = [point for page in ascending for point in page]
    assert flat == expected, (
        f"ascending pages joined gave {flat!r}, expected every point once in order {expected!r}"
    )

    descending = _walk(sw, dict(query, timeOrdering="DESCENDING"))
    sizes = [len(p) for p in descending]
    assert sizes == [2, 2, 1], (
        f"descending pages of maxResults={_PAGE} over {_POINTS} points had sizes {sizes!r}, "
        f"expected [2, 2, 1]"
    )
    flat = [point for page in descending for point in page]
    assert flat == list(reversed(expected)), (
        f"descending pages joined gave {flat!r}, expected {list(reversed(expected))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
