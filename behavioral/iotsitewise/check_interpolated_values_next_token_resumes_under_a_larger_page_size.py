"""interpolated-values-next-token-resumes-under-a-larger-page-size."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interpolated-values-next-token-resumes-under-a-larger-page-size"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_STEP = 10
_SPAN = 60


def _until_settled(read, budget_s: float, what: str) -> str:
    """Poll a resource state until ACTIVE or FAILED; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    state = read()
    while state not in ("ACTIVE", "FAILED"):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {state!r} after {budget_s}s")
        time.sleep(2)
        state = read()
    return state


def _drop_asset(sw, asset_id: str) -> None:
    """Delete the asset and wait until it reads not-found, so its model can go next."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 35.0
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset still readable 35s after its delete")


def _drop_model(sw, model_id: str) -> None:
    """Delete the asset model once it has settled; a missing model counts as deleted."""
    try:
        _until_settled(lambda: sw.describe_asset_model(assetModelId=model_id)
                       ["assetModelStatus"]["state"], 20, "asset model before delete")
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetInterpolatedAssetPropertyValues nextToken from a 3-result page resumes under a larger
    maxResults: the next page holds every remaining interval once, on the line, and carries no token.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pgs-model-"),
        assetModelProperties=[{"name": "TankLevel", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    assert re.fullmatch(_UUID, model_id), f"asset model id {model_id!r} is not a UUID"
    state = _until_settled(lambda: sw.describe_asset_model(assetModelId=model_id)
                           ["assetModelStatus"]["state"], 180, "asset model")
    assert state == "ACTIVE", f"asset model settled {state!r}"
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]
    assert re.fullmatch(_UUID, prop_id), f"property id {prop_id!r} is not a UUID"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-pgs-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    assert re.fullmatch(_UUID, asset_id), f"asset id {asset_id!r} is not a UUID"
    state = _until_settled(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                           180, "asset")
    assert state == "ACTIVE", f"asset settled {state!r}"

    # Two readings on the line level == 100 + seconds since t0.
    t0 = int(time.time()) - 1200
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "level", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": 100.0}, "timestamp": {"timeInSeconds": t0}, "quality": "GOOD"},
            {"value": {"doubleValue": 100.0 + _SPAN}, "timestamp": {"timeInSeconds": t0 + _SPAN},
             "quality": "GOOD"},
        ],
    }])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    query = {"assetId": asset_id, "propertyId": prop_id, "startTimeInSeconds": t0,
             "endTimeInSeconds": t0 + _SPAN, "quality": "GOOD", "intervalInSeconds": _STEP,
             "type": "LINEAR_INTERPOLATION", "maxResults": 3}

    # Ingested readings become readable shortly after the put; poll until the first page fills.
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 90.0))
    first = sw.get_interpolated_asset_property_values(**query)
    while not (first.get("nextToken") and len(first["interpolatedAssetPropertyValues"]) == 3):
        assert time.monotonic() < deadline, (
            f"the ingested readings never produced a full first page with a token: {first!r}")
        time.sleep(2)
        first = sw.get_interpolated_asset_property_values(**query)
    token = first["nextToken"]
    assert 1 <= len(token) <= 4096 and re.fullmatch(r"[A-Za-z0-9+/=]+", token), (
        f"nextToken of length {len(token)} does not match the documented pattern")
    head = [v["timestamp"]["timeInSeconds"] - t0 for v in first["interpolatedAssetPropertyValues"]]
    assert head == [0, 10, 20], f"the first page covered offsets {head!r}, expected [0, 10, 20]"

    rest = sw.get_interpolated_asset_property_values(**dict(query, maxResults=5), nextToken=token)
    tail = [(v["timestamp"]["timeInSeconds"] - t0, v["value"]["doubleValue"])
            for v in rest["interpolatedAssetPropertyValues"]]
    assert tail == [(30, 130.0), (40, 140.0), (50, 150.0), (60, 160.0)], (
        f"the token under maxResults=5 resumed with {tail!r}, expected offsets 30-60 on the line")
    assert "nextToken" not in rest, (
        "the page that reached the end of the range still carried a nextToken")

    # The same token stays usable at the original size: it does not advance once read.
    again = sw.get_interpolated_asset_property_values(**query, nextToken=token)
    again_offsets = [v["timestamp"]["timeInSeconds"] - t0
                     for v in again["interpolatedAssetPropertyValues"]]
    assert again_offsets == [30, 40, 50], (
        f"replaying the token at maxResults=3 returned offsets {again_offsets!r}, expected [30, 40, 50]")
    assert again.get("nextToken"), "a 3-result page short of the range end carried no nextToken"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
