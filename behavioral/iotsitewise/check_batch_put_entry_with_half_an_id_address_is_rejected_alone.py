"""batch-put-entry-with-half-an-id-address-is-rejected-alone."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-entry-with-half-an-id-address-is-rejected-alone"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HALF_ADDRESS = ("Both property ID and asset ID are required. Alternatively, an alias must be"
                 " provided if the IDs are absent.")


def _delete_quietly_if_absent(call):
    """Run a delete; ResourceNotFoundException means already gone, every other error raises."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_state_active(read, name, budget_s=240.0):
    stop = time.monotonic() + budget_s
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"{name} reached state {state!r} instead of ACTIVE")
        time.sleep(2.0)


def _retire_asset(sw, asset_id):
    """Delete the asset and wait until DescribeAsset answers not found."""
    _delete_quietly_if_absent(lambda: sw.delete_asset(assetId=asset_id))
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


def _reading(number, seconds):
    return {"value": {"doubleValue": number}, "quality": "GOOD",
            "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0}}


def _stored(sw, asset_id, prop_id, start, end):
    """All (seconds, number) points of the property in [start, end], following every page."""
    args = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end}
    points = []
    while True:
        page = sw.get_asset_property_value_history(**args)
        points += [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                   for p in page["assetPropertyValueHistory"]]
        if "nextToken" not in page:
            return sorted(points)
        args["nextToken"] = page["nextToken"]


def _stored_until(sw, asset_id, prop_id, window, want, budget_s=90.0):
    stop = time.monotonic() + budget_s
    while True:
        got = _stored(sw, asset_id, prop_id, *window)
        if got == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"history of the property is {got!r}, expected {want!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An ingest entry naming only an assetId or only a propertyId is refused in that entry with
    InvalidRequestException, keeps its values out of the history, and lands once both ids are named.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-meter-model-"),
        assetModelProperties=[
            {"name": "Volts", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Amps", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _delete_quietly_if_absent(
        lambda: sw.delete_asset_model(assetModelId=m)))
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not the documented id form"
    _await_state_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                        "asset model")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-meter-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _retire_asset(sw, a))
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not the documented id form"
    _await_state_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    props = {p["name"]: p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    assert sorted(props) == ["Amps", "Volts"], f"the asset lists properties {sorted(props)!r}"
    assert all(_UUID.match(v) for v in props.values()), f"property ids {props!r}"

    now = int(time.time())
    t1, t2 = now - 240, now - 120
    resp = sw.batch_put_asset_property_value(entries=[
        {"entryId": "only-asset", "assetId": asset_id,
         "propertyValues": [_reading(230.0, t1)]},
        {"entryId": "full-address", "assetId": asset_id, "propertyId": props["Volts"],
         "propertyValues": [_reading(231.5, t1)]},
        {"entryId": "only-property", "propertyId": props["Amps"],
         "propertyValues": [_reading(12.0, t1), _reading(12.5, t2)]},
    ])
    # The order of an error's timestamps is not documented, so they compare sorted.
    refused = {e["entryId"]: [(x["errorCode"], x["errorMessage"],
                               sorted(x["timestamps"], key=lambda t: t["timeInSeconds"]))
                              for x in e["errors"]] for e in resp["errorEntries"]}
    assert len(refused) == len(resp["errorEntries"]), f"repeated error entries: {resp!r}"
    assert refused == {
        "only-asset": [("InvalidRequestException", _HALF_ADDRESS,
                        [{"timeInSeconds": t1, "offsetInNanos": 0}])],
        "only-property": [("InvalidRequestException", _HALF_ADDRESS,
                           [{"timeInSeconds": t1, "offsetInNanos": 0},
                            {"timeInSeconds": t2, "offsetInNanos": 0}])],
    }, f"errorEntries by entryId were {refused!r}"

    window = (now - 3600, now + 60)
    _stored_until(sw, asset_id, props["Volts"], window, [(t1, 231.5)])
    amps = _stored(sw, asset_id, props["Amps"], *window)
    assert amps == [], f"the entry naming only a propertyId still stored {amps!r}"

    # Naming both ids is the legal neighbour. The readings go to later timestamps, so a refused
    # point stored late at t1 or t2 cannot hide behind them: the history must hold only these.
    t3, t4 = now - 90, now - 60
    fixed = sw.batch_put_asset_property_value(entries=[
        {"entryId": "only-property", "assetId": asset_id, "propertyId": props["Amps"],
         "propertyValues": [_reading(12.0, t3), _reading(12.5, t4)]},
    ])
    assert fixed["errorEntries"] == [], f"the completed entry was refused: {fixed!r}"
    _stored_until(sw, asset_id, props["Amps"], window, [(t3, 12.0), (t4, 12.5)])
    # A write issued after the refused one has landed; Volts still holds only its accepted point.
    _stored_until(sw, asset_id, props["Volts"], window, [(t1, 231.5)])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
