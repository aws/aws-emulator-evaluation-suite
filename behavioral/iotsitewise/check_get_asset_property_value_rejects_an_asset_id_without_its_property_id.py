"""get-asset-property-value-rejects-an-asset-id-without-its-property-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-value-rejects-an-asset-id-without-its-property-id"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_GONE = "ResourceNotFoundException"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(value, what):
    """``value`` when it is a lowercase UUID, the shape AWS gives every SiteWise id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} was {value!r}, not a UUID")
    return value


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted and answered {answer!r}")


def _until(read, done, what, budget_s=180.0):
    """Re-read until ``done(value)`` holds; raises naming ``what`` once the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _is_gone(read):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _remove(delete, read, what):
    """Delete, then wait until the describe answers not-found, so dependants delete after it."""
    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
        _until(lambda: _is_gone(read), bool, f"{what} deletion", budget_s=150.0)
    return go


def _asset_with_alias(ctx, sw, alias):
    """An ACTIVE asset of a one-measurement model whose measurement carries ``alias``."""
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-gapv-model-"),
        assetModelDescription="sim2real asset-id-only read",
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "unit": "kPa",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_remove(lambda: sw.delete_asset_model(assetModelId=model),
                           lambda: sw.describe_asset_model(assetModelId=model), "asset model"))
    _shaped(model, "the created asset model id")
    described = _until(lambda: sw.describe_asset_model(assetModelId=model),
                       lambda d: d["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
                       "asset model activation")
    assert described["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled {described['assetModelStatus']!r}, expected ACTIVE")
    prop = _shaped(described["assetModelProperties"][0]["id"], "the measurement property id")

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-gapv-asset-"),
                            assetModelId=model, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(_remove(lambda: sw.delete_asset(assetId=asset),
                           lambda: sw.describe_asset(assetId=asset), "asset"))
    _shaped(asset, "the created asset id")
    state = _until(lambda: sw.describe_asset(assetId=asset)["assetStatus"],
                   lambda s: s["state"] in ("ACTIVE", "FAILED"), "asset activation")
    assert state["state"] == "ACTIVE", f"asset settled {state!r}, expected ACTIVE"
    sw.update_asset_property(assetId=asset, propertyId=prop, propertyAlias=alias)
    return asset, prop


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetAssetPropertyValue needs the property id beside the asset id: an asset id alone is
    refused, and adding the property id to the same request reads the latest reading.
    """
    sw = ctx.client("iotsitewise")
    alias = "/sim2real/plant-b/" + ctx.unique_name("line")
    asset, prop = _asset_with_alias(ctx, sw, alias)

    stamp = int(time.time()) - 45
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "older", "assetId": asset, "propertyId": prop,
        "propertyValues": [
            {"value": {"doubleValue": 7.5}, "quality": "GOOD",
             "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0}},
            {"value": {"doubleValue": 8.75}, "quality": "GOOD",
             "timestamp": {"timeInSeconds": stamp + 15, "offsetInNanos": 0}},
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were refused: {put['errorEntries']!r}"

    latest = _until(lambda: sw.get_asset_property_value(assetId=asset, propertyId=prop)
                    .get("propertyValue", {}),
                    lambda v: v.get("timestamp", {}).get("timeInSeconds") == stamp + 15,
                    "the newer reading becoming the latest value", 120.0)
    assert latest["value"] == {"doubleValue": 8.75}, (
        f"the latest value was {latest!r}, expected the reading at the later timestamp")

    refused = _refusal(lambda: sw.get_asset_property_value(assetId=asset))
    assert refused == (
        "InvalidRequestException",
        "Both property ID and asset ID are required. "
        "Alternatively, an alias must be provided if the IDs are absent.",
    ), f"an asset id with no property id was answered {refused!r}"

    again = sw.get_asset_property_value(assetId=asset, propertyId=prop)["propertyValue"]
    assert again == latest, f"after the refusal the ids read {again!r}, before it {latest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
