"""batch-get-asset-property-value-history-pages-in-requested-time-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-pages-in-requested-time-order"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_READINGS = [11.5, 12.25, 13.0, 14.75, 15.5]


def _await(read, accept, what, budget_s=180.0):
    """Repeat ``read`` until ``accept`` holds, failing with ``what`` and the last value."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not observed in {budget_s}s; last {value!r}")
        time.sleep(2)


def _delete_asset_and_wait(sw, asset_id):
    """The model cannot be deleted while the asset exists, so wait for not-found."""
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
    raise AssertionError("asset still present 50s after DeleteAsset")


def _delete_model(sw, model_id):
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _walk(sw, entry, page_size):
    """Every page of one entry's history: (values in page order, page sizes)."""
    values, sizes, token = [], [], None
    for _ in range(8):
        kwargs = {"entries": [entry], "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**kwargs)
        assert page["errorEntries"] == [], f"history page carried error entries {page['errorEntries']!r}"
        got = [p["value"]["doubleValue"] for e in page["successEntries"] for p in e["assetPropertyValueHistory"]]
        values += got
        sizes.append(len(got))
        token = page.get("nextToken")
        if not token:
            return values, sizes
    raise AssertionError(f"history still paging after 8 pages; values so far {values!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory pages an entry's ingested values oldest-first by default
    and newest-first for DESCENDING, each page at most maxResults, none repeated or lost.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hist-model-"),
        assetModelProperties=[{"name": "Level", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_model(sw, mid))
    state = _await(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model terminal state",
    )
    assert state == "ACTIVE", f"asset model settled {state!r}, expected 'ACTIVE'"
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hist-asset-"), assetModelId=model_id, tags={"sim2real": CHECK}
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_asset_and_wait(sw, aid))
    asset = _await(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset terminal state",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled {asset['assetStatus']!r}"
    prop_id = asset["assetProperties"][0]["id"]

    base = int(time.time()) - 120
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "readings", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": base + i}, "quality": "GOOD"}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"BatchPutAssetPropertyValue refused entries {put['errorEntries']!r}"

    entry = {"entryId": "level", "assetId": asset_id, "propertyId": prop_id,
             "startDate": base - 10, "endDate": base + 60}
    _await(
        lambda: _walk(sw, entry, 20)[0],
        lambda vals: len(vals) == len(_READINGS),
        "all five readings in the history",
    )

    ascending, sizes = _walk(sw, entry, 2)
    assert ascending == _READINGS, f"default order returned {ascending!r}, expected {_READINGS!r}"
    assert max(sizes) <= 2 and len(sizes) >= 3, f"maxResults=2 produced page sizes {sizes!r}"

    descending, sizes = _walk(sw, dict(entry, timeOrdering="DESCENDING"), 2)
    assert descending == _READINGS[::-1], f"DESCENDING returned {descending!r}, expected {_READINGS[::-1]!r}"
    assert max(sizes) <= 2 and len(sizes) >= 3, f"DESCENDING maxResults=2 produced page sizes {sizes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
