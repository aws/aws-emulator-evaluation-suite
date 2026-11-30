"""batch-get-asset-property-aggregates-every-entry-refused-still-answers."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-aggregates-every-entry-refused-still-answers"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

UUID_ID = re.compile(
    r"^(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
BY_IDS = "Property not found (Property Id = "
BY_ALIAS = "Property not found (Property Alias = "
IDS_OR_ALIAS = ("[Both property ID and asset ID are required. Alternatively, an alias "
                "must be provided if the IDs are absent.]")


def _active(read, label: str, budget_s: float = 180.0) -> None:
    """Poll a status read to ACTIVE; FAILED or running out of time raises."""
    stop = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < stop:
        seen = read()
        if seen["state"] == "ACTIVE":
            return
        if seen["state"] == "FAILED":
            raise AssertionError(f"{label} FAILED: {seen!r}")
        time.sleep(2)
    raise AssertionError(f"{label} not ACTIVE after {budget_s}s: {seen!r}")


def _asset_gone(sw, asset_id: str) -> None:
    """Delete the asset and wait for not-found, so the model delete that follows can succeed."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for _ in range(60):
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset still describable 120 s after delete_asset")


def _model_gone(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _uuid(value: str, what: str) -> str:
    """Hand back an id SiteWise minted once it matches the model's ID pattern."""
    assert UUID_ID.match(value), f"{what} {value!r} does not match the ID pattern"
    return value


def _expect_refusals(refused: dict, missing: dict) -> None:
    """Grade the refused entries: not-found ones by lookup form, the id-less one exactly."""
    assert set(refused) == {*missing, "property-only"}, (
        f"errorEntries carried ids {sorted(refused)!r}")
    for entry_id, form in missing.items():
        code, message = refused[entry_id]
        assert code == "ResourceNotFoundException", f"{entry_id} refused with code {code!r}"
        assert message.startswith(form) and message.endswith(")"), (
            f"{entry_id} message {message!r} is not the {form!r} not-found form")
    assert refused["property-only"] == ("InvalidRequestException", IDS_OR_ALIAS), (
        f"property-only refused as {refused['property-only']!r}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An aggregates batch with no resolvable entry still answers 200 and refuses each entry by
    its entryId; repointing one entry at a real property returns that entry's computed buckets.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-kiln-model-"),
        assetModelProperties=[{"name": "Heat", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _model_gone(sw, mid))
    _uuid(model_id, "assetModelId")
    _active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"], "model")
    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-kiln-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _asset_gone(sw, aid))
    _uuid(asset_id, "assetId")
    _active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    heat = _uuid(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"], "Heat id")

    minute = (int(time.time()) - 1200) // 60 * 60
    samples = [(minute + 10, 2.0), (minute + 30, 6.0), (minute + 50, 10.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "heat", "assetId": asset_id, "propertyId": heat,
        "propertyValues": [{"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t},
                            "quality": "GOOD"} for t, v in samples],
    }])
    assert put["errorEntries"] == [], f"seed write refused: {put['errorEntries']!r}"

    span = {"aggregateTypes": ["COUNT", "MAXIMUM"], "resolution": "1m",
            "startDate": minute, "endDate": minute + 60}
    ghost_asset, ghost_prop = str(uuid.uuid4()), str(uuid.uuid4())
    alias = f"/sim2real/{ctx.unique_name('unbound-')}/heat"
    batch = [
        {"entryId": "asset-missing", "assetId": ghost_asset, "propertyId": heat, **span},
        {"entryId": "property-missing", "assetId": asset_id, "propertyId": ghost_prop, **span},
        {"entryId": "alias-unbound", "propertyAlias": alias, **span},
        {"entryId": "property-only", "propertyId": heat, **span},
    ]
    resp = sw.batch_get_asset_property_aggregates(entries=batch)
    refused = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]}
    assert resp["successEntries"] == [], f"successEntries not empty: {resp['successEntries']!r}"
    _expect_refusals(refused, {"asset-missing": BY_IDS, "property-missing": BY_IDS,
                               "alias-unbound": BY_ALIAS})

    repointed = [dict(batch[0], assetId=asset_id), *batch[1:]]
    # Aggregates are computed after ingestion; poll until the bucket holds all three samples.
    stop = time.monotonic() + 240
    while True:
        resp = sw.batch_get_asset_property_aggregates(entries=repointed)
        ok = {e["entryId"]: e["aggregatedValues"] for e in resp["successEntries"]}
        buckets = ok.get("asset-missing") or []
        if (buckets and buckets[0]["value"].get("count") == 3.0) or time.monotonic() > stop:
            break
        time.sleep(2)
    assert set(ok) == {"asset-missing"}, f"repointed batch succeeded for {sorted(ok)!r}"
    assert len(buckets) == 1, f"expected one 1m bucket, got {buckets!r}"
    agg = buckets[0]["value"]
    assert (agg.get("count"), agg.get("maximum")) == (3.0, 10.0), (
        f"bucket aggregates {agg!r}, expected count 3.0 and maximum 10.0")
    left = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]}
    _expect_refusals(left, {"property-missing": BY_IDS, "alias-unbound": BY_ALIAS})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
