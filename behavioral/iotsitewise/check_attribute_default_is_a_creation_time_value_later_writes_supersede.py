"""attribute-default-is-a-creation-time-value-later-writes-supersede."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-default-is-a-creation-time-value-later-writes-supersede"
GROUP = "attributes"
SERVICES = ["iotsitewise"]

_DEFAULT = "line-north"
_EARLIER = "line-east"
_LATER = "line-south"

# Asset models, assets and properties are identified by a lowercase UUID that is not the nil UUID.
_SITEWISE_ID = re.compile(r"(?!0{8}-0{4}-0{4}-0{4}-0{12})[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid_shaped(value, name: str) -> None:
    ok = isinstance(value, str) and _SITEWISE_ID.fullmatch(value) is not None
    assert ok, f"{name} is not a non-nil lowercase UUID (a {type(value).__name__})"


def _limit(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _not_found_eventually(read, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException; any other error raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_asset_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _not_found_eventually(lambda: sw.describe_asset_model(assetModelId=model_id), "asset model")


def _drop_asset(sw, asset_id: str) -> None:
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _not_found_eventually(lambda: sw.describe_asset(assetId=asset_id), "asset")


def _wait_active(ctx, read, key: str, label: str) -> dict:
    deadline = time.monotonic() + _limit(ctx, 240.0)
    while True:
        got = read()
        state = got[key]["state"]
        if state == "ACTIVE":
            return got
        assert state in ("CREATING", "UPDATING", "PROPAGATING"), f"{label} settled in {got[key]!r}"
        assert time.monotonic() < deadline, f"{label} still {state!r} at its deadline"
        time.sleep(2)


def _timeline(sw, asset_id: str, prop_id: str, start: int, end: int) -> list:
    out, token = [], None
    while True:
        kwargs = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end,
                  "timeOrdering": "ASCENDING"}
        if token:
            kwargs["nextToken"] = token
        page = sw.get_asset_property_value_history(**kwargs)
        out.extend((p["timestamp"]["timeInSeconds"], p["value"].get("stringValue"))
                   for p in page["assetPropertyValueHistory"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An asset's attribute holds its model default as a value stamped when the asset was created:
    a write stamped earlier joins the history below it, and only a later stamp becomes the latest.
    """
    sw = ctx.client("iotsitewise")
    created = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-attr-model-"),
        assetModelProperties=[
            {"name": "production_line", "dataType": "STRING",
             "type": {"attribute": {"defaultValue": _DEFAULT}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = created["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_asset_model(sw, mid))
    _uuid_shaped(model_id, "assetModelId")
    model = _wait_active(ctx, lambda: sw.describe_asset_model(assetModelId=model_id),
                         "assetModelStatus", "asset model")
    assert [p["name"] for p in model["assetModelProperties"]] == ["production_line"], (
        f"the model describes {[p['name'] for p in model['assetModelProperties']]!r}"
    )
    prop_id = model["assetModelProperties"][0]["id"]
    _uuid_shaped(prop_id, "the production_line property id")

    written = sw.create_asset(assetName=ctx.unique_name("sim2real-attr-moved-"), assetModelId=model_id,
                              tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=written: _drop_asset(sw, aid))
    _uuid_shaped(written, "the first assetId")
    sibling = sw.create_asset(assetName=ctx.unique_name("sim2real-attr-kept-"), assetModelId=model_id,
                              tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=sibling: _drop_asset(sw, aid))
    _uuid_shaped(sibling, "the second assetId")
    assert sibling != written, "both CreateAsset calls answered the same assetId"
    asset = _wait_active(ctx, lambda: sw.describe_asset(assetId=written), "assetStatus", "asset")
    twin = _wait_active(ctx, lambda: sw.describe_asset(assetId=sibling), "assetStatus", "asset")

    born = int(asset["assetCreationDate"].timestamp())
    earlier, later = born - 120, int(time.time()) + 2

    def reading(text: str, at: int) -> dict:
        return {"value": {"stringValue": text}, "timestamp": {"timeInSeconds": at}, "quality": "GOOD"}

    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "relocate", "assetId": written, "propertyId": prop_id,
        "propertyValues": [reading(_EARLIER, earlier), reading(_LATER, later)],
    }])
    assert put["errorEntries"] == [], f"the attribute writes were refused: {put['errorEntries']!r}"

    deadline = time.monotonic() + _limit(ctx, 120.0)
    while True:
        history = _timeline(sw, written, prop_id, earlier - 1, later)
        if len(history) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [text for _, text in history] == [_EARLIER, _DEFAULT, _LATER], (
        f"the written asset's attribute history was {history!r}"
    )
    stamps = [at for at, _ in history]
    assert stamps[0] == earlier and stamps[2] == later, (
        f"history stamps {stamps!r}; writes were stamped {earlier} and {later}"
    )
    assert stamps[1] == born, (
        f"the default is stamped {stamps[1]}, {stamps[1] - born:+d}s from the asset's creation date {born}"
    )

    while True:
        latest = sw.get_asset_property_value(assetId=written, propertyId=prop_id)["propertyValue"]
        if latest["value"] == {"stringValue": _LATER} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (latest["value"], latest["timestamp"]["timeInSeconds"]) == ({"stringValue": _LATER}, later), (
        f"the written asset's latest attribute value was {latest!r}"
    )
    kept = sw.get_asset_property_value(assetId=sibling, propertyId=prop_id)["propertyValue"]
    twin_born = int(twin["assetCreationDate"].timestamp())
    assert (kept["value"], kept["timestamp"]["timeInSeconds"]) == ({"stringValue": _DEFAULT}, twin_born), (
        f"the sibling's attribute read back {kept!r}; its creation date is {twin_born}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
