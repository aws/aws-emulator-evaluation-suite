"""unwritten-alias-time-series-rejected-beside-asset-property-ingest."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unwritten-alias-time-series-rejected-beside-asset-property-ingest"
GROUP = "account-configuration"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_NOT_FOUND = (
    "dataAlias with accountId AwsAccountId{value=<account>}, "
    "alias PropertyAlias(super=PropertyAlias{value=<alias>}) not found"
)
_NO_SERIES = "Provided Alias <alias> didn't contain timeSeries"


def _wait_budget(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner leaves, never under 10 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 30.0))


def _until(ctx, read, ready, what: str, cap_s: float = 120.0):
    """``read()`` until ``ready(result)``; fails naming ``what`` and the last answer."""
    deadline = time.monotonic() + _wait_budget(ctx, cap_s)
    delay = 1.0
    while True:
        last = read()
        if ready(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last answer {last!r}")
        time.sleep(delay)
        delay = min(3.0, delay * 1.5)


def _or_none(read):
    """``read()``, or None when the target answers ResourceNotFoundException."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _remove(ctx, delete, read, what: str) -> None:
    """Delete unless already gone, then wait until ``read`` answers not found."""
    if _or_none(read) is None:
        return
    _or_none(delete)
    _until(ctx, lambda: _or_none(read), lambda r: r is None, f"{what} deletion")


def _associated_aliases(sw, asset_id: str) -> set:
    pages = sw.get_paginator("list_time_series").paginate(
        assetId=asset_id, timeSeriesType="ASSOCIATED"
    )
    return {s.get("alias") for page in pages for s in page["TimeSeriesSummaries"]}


def _storage_view(answer: dict) -> dict:
    return {k: answer.get(k) for k in (
        "storageType", "multiLayerStorage", "disassociatedDataStorage", "retentionPeriod",
        "warmTier", "configurationStatus",
    )}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Storage describes a cold tier only for multi-layer storage and reads ACTIVE; a value sent
    to an asset property's alias creates its listed time series, an unwritten sibling alias is
    refused, and once the series is deleted its alias is refused as holding no series.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_DescribeStorageConfiguration.html
    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_DescribeTimeSeries.html
    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_DeleteTimeSeries.html
    """
    sw = ctx.client("iotsitewise")

    storage = sw.describe_storage_configuration()
    kind = storage.get("storageType")
    # A cold tier is described exactly when data is also stored outside the hot tier.
    assert ("multiLayerStorage" in storage) == (kind == "MULTI_LAYER_STORAGE"), (
        f"storageType {kind!r} with multiLayerStorage present: {'multiLayerStorage' in storage}"
    )
    state = storage.get("configurationStatus", {}).get("state")
    assert state == "ACTIVE", f"configurationStatus.state is {state!r}"

    name = ctx.unique_name("sim2real-line-")
    model = sw.create_asset_model(
        assetModelName=f"{name}-model",
        assetModelDescription="sim2real line model",
        assetModelProperties=[{
            "name": "flow",
            "dataType": "DOUBLE",
            "unit": "L/min",
            "type": {"measurement": {}},
        }],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not a UUID"
    ctx.on_cleanup(lambda mid=model_id: _remove(
        ctx, lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid), f"asset model {mid}"))
    described = _until(ctx, lambda: sw.describe_asset_model(assetModelId=model_id),
                       lambda r: r["assetModelStatus"]["state"] == "ACTIVE", "the asset model ACTIVE")
    property_id = described["assetModelProperties"][0]["id"]
    assert _UUID.match(property_id), f"property id {property_id!r} is not a UUID"

    asset = sw.create_asset(assetName=f"{name}-asset", assetModelId=model_id,
                            assetDescription="sim2real line asset", tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not a UUID"
    ctx.on_cleanup(lambda aid=asset_id: _remove(
        ctx, lambda: sw.delete_asset(assetId=aid),
        lambda: sw.describe_asset(assetId=aid), f"asset {aid}"))
    _until(ctx, lambda: sw.describe_asset(assetId=asset_id),
           lambda r: r["assetStatus"]["state"] == "ACTIVE", "the asset ACTIVE")

    written = f"/{name}/flow"
    unwritten = f"/{name}/pressure"
    sw.update_asset_property(assetId=asset_id, propertyId=property_id, propertyAlias=written)
    ctx.on_cleanup(lambda a=written: _remove(
        ctx, lambda: sw.delete_time_series(alias=a),
        lambda: sw.describe_time_series(alias=a), f"time series {a}"))
    _until(ctx, lambda: sw.describe_asset(assetId=asset_id),
           lambda r: r["assetStatus"]["state"] == "ACTIVE", "the asset ACTIVE after the alias")

    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "first",
        "propertyAlias": written,
        "propertyValues": [{
            "value": {"doubleValue": 3.5},
            "timestamp": {"timeInSeconds": int(time.time()) - 30, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }])
    assert put["errorEntries"] == [], f"the write was refused per entry: {put['errorEntries']!r}"

    series = _until(ctx, lambda: _or_none(lambda: sw.describe_time_series(alias=written)), bool,
                    "the time series appearing")
    assert series["alias"] == written, f"described alias {series['alias']!r}, expected {written!r}"
    assert (series.get("assetId"), series.get("propertyId")) == (asset_id, property_id), (
        f"the time series names asset {series.get('assetId')!r} property {series.get('propertyId')!r}"
    )
    assert _UUID.match(series["timeSeriesId"]), f"timeSeriesId {series['timeSeriesId']!r} is not a UUID"
    assert series["timeSeriesArn"].endswith(f":time-series/{series['timeSeriesId']}"), (
        "timeSeriesArn does not end with the time series id"
    )
    assert series.get("dataType") == "DOUBLE", f"dataType {series.get('dataType')!r}, expected 'DOUBLE'"

    code, message = _refusal(lambda: sw.describe_time_series(alias=unwritten))
    masked = message.replace(ctx.account, "<account>").replace(unwritten, "<alias>")
    assert (code, masked) == ("ResourceNotFoundException", _NOT_FOUND), (
        f"describing an alias never written answered {code!r} {masked!r}"
    )

    listed = _until(ctx, lambda: _associated_aliases(sw, asset_id), lambda s: written in s,
                    "the time series listing")
    assert listed == {written}, f"time series of the asset are {sorted(listed)!r}"

    sw.delete_time_series(alias=written)
    _until(ctx, lambda: _or_none(lambda: sw.describe_time_series(alias=written)),
           lambda r: r is None, "time series deletion")
    code, message = _refusal(lambda: sw.describe_time_series(alias=written))
    masked = message.replace(ctx.account, "<account>").replace(written, "<alias>")
    # The alias stays on the property, so the refusal names an alias without a series.
    assert (code, masked) == ("ResourceNotFoundException", _NO_SERIES), (
        f"describing the deleted alias answered {code!r} {masked!r}"
    )
    remaining = _until(ctx, lambda: _associated_aliases(sw, asset_id), lambda s: written not in s,
                       "the deleted time series leaving the listing")
    assert remaining == set(), f"after delete, the asset still lists {sorted(remaining)!r}"

    later = sw.describe_storage_configuration()
    assert _storage_view(later) == _storage_view(storage), (
        f"the storage configuration changed from {_storage_view(storage)!r} to {_storage_view(later)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
