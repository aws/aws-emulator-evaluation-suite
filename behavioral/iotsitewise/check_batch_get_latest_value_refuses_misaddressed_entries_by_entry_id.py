"""batch-get-latest-value-refuses-misaddressed-entries-by-entry-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-latest-value-refuses-misaddressed-entries-by-entry-id"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_NEEDS_BOTH = ("[Both property ID and asset ID are required. Alternatively, an alias must be"
               " provided if the IDs are absent.]")
_NOT_ALL_THREE = ("[Either an alias can be provided OR both property ID and asset ID. All three"
                  " cannot be provided.]")


def _ignore_missing(call):
    """Run a delete; only the resource's own not-found code means it is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_active(describe, what, budget_s=240.0):
    stop = time.monotonic() + budget_s
    while True:
        state = describe()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"{what} stopped at state {state!r}")
        time.sleep(2.0)


def _drop_asset(sw, asset_id):
    """Delete the asset and wait until it reads as not found, so its model can go after it."""
    _ignore_missing(lambda: sw.delete_asset(assetId=asset_id))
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


def _by_entry(resp):
    """Split a batch answer into served entries and (code, message) refusals, each by entryId."""
    served = {e["entryId"]: e for e in resp["successEntries"]}
    refused = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]}
    assert len(served) == len(resp["successEntries"]), f"repeated served ids: {resp!r}"
    assert len(refused) == len(resp["errorEntries"]), f"repeated refused ids: {resp!r}"
    return served, refused


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A latest-value batch refuses each entry that names an incomplete or over-full property address
    under its own entryId with InvalidRequestException, whatever its position, and serves the rest.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-model-"),
        assetModelProperties=[
            {"name": "Rpm", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _ignore_missing(lambda: sw.delete_asset_model(assetModelId=m)))
    assert _UUID.match(model_id), f"assetModelId {model_id!r} is not the documented id form"
    _wait_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                 "asset model")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-pump-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _drop_asset(sw, a))
    assert _UUID.match(asset_id), f"assetId {asset_id!r} is not the documented id form"
    _wait_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    assert [p["name"] for p in props] == ["Rpm"], f"the asset lists properties {props!r}"
    rpm = props[0]["id"]
    assert _UUID.match(rpm), f"property id {rpm!r} is not the documented id form"

    stamp = int(time.time()) - 90
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": rpm,
        "propertyValues": [{"value": {"doubleValue": 1480.5}, "quality": "GOOD",
                            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0}}],
    }])
    assert put["errorEntries"] == [], f"the seed value was refused: {put['errorEntries']!r}"

    alias = f"/sim2real/{ctx.unique_name('pump-')}/rpm"
    entries = [
        {"entryId": "served", "assetId": asset_id, "propertyId": rpm},
        {"entryId": "asset-alone", "assetId": asset_id},
        {"entryId": "property-alone", "propertyId": rpm},
        {"entryId": "alias-and-ids", "assetId": asset_id, "propertyId": rpm,
         "propertyAlias": alias},
        {"entryId": "no-address"},
    ]
    expected_refusals = {
        "asset-alone": ("InvalidRequestException", _NEEDS_BOTH),
        "property-alone": ("InvalidRequestException", _NEEDS_BOTH),
        "alias-and-ids": ("InvalidRequestException", _NOT_ALL_THREE),
        "no-address": ("InvalidRequestException", _NEEDS_BOTH),
    }

    # The seed may take a moment to become the latest value; the refusals never change.
    stop = time.monotonic() + 90.0
    while True:
        served, refused = _by_entry(sw.batch_get_asset_property_value(entries=entries))
        if "assetPropertyValue" in served.get("served", {}) or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert refused == expected_refusals, f"refusals by entryId were {refused!r}"
    assert set(served) == {"served"}, f"served entries were {sorted(served)!r}"
    latest = served["served"].get("assetPropertyValue")
    assert latest == {"value": {"doubleValue": 1480.5}, "quality": "GOOD",
                      "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0}}, (
        f"the well-addressed entry returned {latest!r}")

    # The same entries in reverse order map to the same refusals: they follow entryId, not position.
    served_rev, refused_rev = _by_entry(
        sw.batch_get_asset_property_value(entries=list(reversed(entries))))
    assert refused_rev == expected_refusals, f"reversed batch refused {refused_rev!r}"
    assert set(served_rev) == {"served"}, f"reversed batch served {sorted(served_rev)!r}"
    assert served_rev["served"].get("assetPropertyValue") == latest, (
        f"reversed batch returned {served_rev['served']!r} for the well-addressed entry")

    # Completing each incomplete address, and dropping the alias, lets every entry be served.
    repaired = [
        {"entryId": "asset-alone", "assetId": asset_id, "propertyId": rpm},
        {"entryId": "property-alone", "assetId": asset_id, "propertyId": rpm},
        {"entryId": "alias-and-ids", "assetId": asset_id, "propertyId": rpm},
    ]
    served_fix, refused_fix = _by_entry(sw.batch_get_asset_property_value(entries=repaired))
    assert refused_fix == {}, f"repaired entries were still refused: {refused_fix!r}"
    assert {k: v.get("assetPropertyValue") for k, v in served_fix.items()} == {
        "asset-alone": latest, "property-alone": latest, "alias-and-ids": latest,
    }, f"repaired entries returned {served_fix!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
