"""batch-put-value-of-the-wrong-data-type-is-rejected-per-entry."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-value-of-the-wrong-data-type-is-rejected-per-entry"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _swallow_not_found(call):
    """Run a delete; a ResourceNotFoundException means it is gone, anything else raises."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _until_active(read_status, label, budget_s=240.0):
    stop = time.monotonic() + budget_s
    while True:
        state = read_status()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"{label} ended in state {state!r}")
        time.sleep(2.0)


def _remove_asset(sw, asset_id):
    """Delete the asset, then wait for it to read as not found before its model is deleted."""
    _swallow_not_found(lambda: sw.delete_asset(assetId=asset_id))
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


def _tqv(value, seconds):
    return {"value": value, "quality": "GOOD",
            "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0}}


def _history(sw, asset_id, prop_id, start, end):
    """Every (seconds, value variant) the property history holds in [start, end], all pages."""
    args = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end}
    seen = []
    while True:
        page = sw.get_asset_property_value_history(**args)
        seen += [(p["timestamp"]["timeInSeconds"], p["value"])
                 for p in page["assetPropertyValueHistory"]]
        if "nextToken" not in page:
            return sorted(seen, key=lambda pair: pair[0])
        args["nextToken"] = page["nextToken"]


def _history_until(sw, asset_id, prop_id, window, want, budget_s=90.0):
    stop = time.monotonic() + budget_s
    while True:
        got = _history(sw, asset_id, prop_id, *window)
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"property history is {got!r}, expected {want!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A value whose variant does not match its property's data type is refused in that entry alone
    with InvalidRequestException, stores nothing, and the matching variant for that property then
    lands.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-valve-model-"),
        assetModelProperties=[
            {"name": "Opening", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Mode", "dataType": "STRING", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(
        lambda m=model_id: _swallow_not_found(lambda: sw.delete_asset_model(assetModelId=m)))
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not the documented id form"
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-valve-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _remove_asset(sw, a))
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not the documented id form"
    _until_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    props = {p["name"]: p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    assert sorted(props) == ["Mode", "Opening"], f"the asset lists properties {sorted(props)!r}"
    assert all(_UUID.match(v) for v in props.values()), f"property ids {props!r}"

    now = int(time.time())
    t_good, t_bad = now - 300, now - 200
    resp = sw.batch_put_asset_property_value(entries=[
        {"entryId": "opening-ok", "assetId": asset_id, "propertyId": props["Opening"],
         "propertyValues": [_tqv({"doubleValue": 42.5}, t_good)]},
        {"entryId": "opening-as-text", "assetId": asset_id, "propertyId": props["Opening"],
         "propertyValues": [_tqv({"stringValue": "half"}, t_bad)]},
        {"entryId": "mode-as-number", "assetId": asset_id, "propertyId": props["Mode"],
         "propertyValues": [_tqv({"doubleValue": 3.0}, t_bad)]},
    ])
    refused = {e["entryId"]: [(x["errorCode"], x["errorMessage"], x["timestamps"])
                              for x in e["errors"]] for e in resp["errorEntries"]}
    assert len(refused) == len(resp["errorEntries"]), f"repeated error entries: {resp!r}"
    assert refused == {
        "opening-as-text": [("InvalidRequestException",
                             "Property value does not match data type DOUBLE",
                             [{"timeInSeconds": t_bad, "offsetInNanos": 0}])],
        "mode-as-number": [("InvalidRequestException",
                            "Property value does not match data type STRING",
                            [{"timeInSeconds": t_bad, "offsetInNanos": 0}])],
    }, f"errorEntries by entryId were {refused!r}"

    window = (now - 3600, now + 60)
    _history_until(sw, asset_id, props["Opening"], window, [(t_good, {"doubleValue": 42.5})])
    opening_before = _history(sw, asset_id, props["Opening"], *window)
    assert all(t != t_bad for t, _ in opening_before), (
        f"the refused DOUBLE entry still stored {opening_before!r}")
    mode_before = _history(sw, asset_id, props["Mode"], *window)
    assert mode_before == [], f"the refused STRING entry still stored {mode_before!r}"

    # The matching variants are accepted for both properties. They go to a later timestamp, so a
    # refused point stored late at t_bad cannot hide behind them: the history must hold only these.
    t_fix = now - 100
    fixed = sw.batch_put_asset_property_value(entries=[
        {"entryId": "opening-as-number", "assetId": asset_id, "propertyId": props["Opening"],
         "propertyValues": [_tqv({"doubleValue": 50.0}, t_fix)]},
        {"entryId": "mode-as-text", "assetId": asset_id, "propertyId": props["Mode"],
         "propertyValues": [_tqv({"stringValue": "manual"}, t_fix)]},
    ])
    assert fixed["errorEntries"] == [], f"matching variants were refused: {fixed['errorEntries']!r}"
    _history_until(sw, asset_id, props["Opening"], window,
                   [(t_good, {"doubleValue": 42.5}), (t_fix, {"doubleValue": 50.0})])
    _history_until(sw, asset_id, props["Mode"], window, [(t_fix, {"stringValue": "manual"})])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
