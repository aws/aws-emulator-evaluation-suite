"""batch-get-latest-value-serves-an-unwritten-property-without-a-value."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-latest-value-serves-an-unwritten-property-without-a-value"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _not_found_is_done(call):
    """Run a delete; only ResourceNotFoundException is accepted as already deleted."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_active(read, label, budget_s=240.0):
    stop = time.monotonic() + budget_s
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"{label} is {state!r}, not ACTIVE")
        time.sleep(2.0)


def _purge_asset(sw, asset_id):
    """Delete the asset and wait for DescribeAsset to answer not found."""
    _not_found_is_done(lambda: sw.delete_asset(assetId=asset_id))
    stop = time.monotonic() + 90.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("asset still readable 90 s after DeleteAsset")
        time.sleep(2.0)


def _latest(sw, entries):
    """One latest-value batch, as {entryId: served entry}, asserting nothing was refused."""
    resp = sw.batch_get_asset_property_value(entries=entries)
    assert resp["errorEntries"] == [], f"well-addressed entries were refused: {resp['errorEntries']!r}"
    served = {e["entryId"]: e for e in resp["successEntries"]}
    assert len(served) == len(resp["successEntries"]), f"repeated served ids: {resp!r}"
    return served


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A latest-value batch serves a property that holds no data as a success entry carrying only
    its entryId, beside a written property's value, and serves the value once one is written.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-tank-model-"),
        assetModelProperties=[
            {"name": "Depth", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "State", "dataType": "STRING", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _not_found_is_done(
        lambda: sw.delete_asset_model(assetModelId=m)))
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not the documented id form"
    _poll_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                 "asset model")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-tank-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _purge_asset(sw, a))
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not the documented id form"
    _poll_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    props = {p["name"]: p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    assert sorted(props) == ["Depth", "State"], f"the asset lists properties {sorted(props)!r}"

    stamp = int(time.time()) - 60
    depth_tqv = {"value": {"doubleValue": 3.25}, "quality": "GOOD",
                 "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0}}
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "depth", "assetId": asset_id, "propertyId": props["Depth"],
        "propertyValues": [depth_tqv],
    }])
    assert put["errorEntries"] == [], f"the depth reading was refused: {put['errorEntries']!r}"

    entries = [
        {"entryId": "depth", "assetId": asset_id, "propertyId": props["Depth"]},
        {"entryId": "state", "assetId": asset_id, "propertyId": props["State"]},
    ]
    stop = time.monotonic() + 90.0
    while True:
        served = _latest(sw, entries)
        if "assetPropertyValue" in served.get("depth", {}) or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert served == {
        "depth": {"entryId": "depth", "assetPropertyValue": depth_tqv},
        "state": {"entryId": "state"},
    }, f"served entries were {served!r}"

    state_tqv = {"value": {"stringValue": "filling"}, "quality": "UNCERTAIN",
                 "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0}}
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "state", "assetId": asset_id, "propertyId": props["State"],
        "propertyValues": [state_tqv],
    }])
    assert put["errorEntries"] == [], f"the state reading was refused: {put['errorEntries']!r}"
    want = {
        "depth": {"entryId": "depth", "assetPropertyValue": depth_tqv},
        "state": {"entryId": "state", "assetPropertyValue": state_tqv},
    }
    stop = time.monotonic() + 90.0
    while True:
        served = _latest(sw, entries)
        if served == want:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"after the state write, served entries were {served!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
