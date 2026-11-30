"""batch-get-asset-property-value-every-entry-refused-still-answers."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-every-entry-refused-still-answers"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

SITEWISE_ID = re.compile(
    r"^(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ID_LOOKUP = "Property not found (Property Id = "
ALIAS_LOOKUP = "Property not found (Property Alias = "


def _until_active(read, label: str, budget_s: float = 180.0) -> None:
    """Poll a status read until ACTIVE; a FAILED state or the deadline raises."""
    stop = time.monotonic() + budget_s
    status = None
    while time.monotonic() < stop:
        status = read()
        if status["state"] == "ACTIVE":
            return
        if status["state"] == "FAILED":
            raise AssertionError(f"{label} FAILED: {status!r}")
        time.sleep(2)
    raise AssertionError(f"{label} still {status!r} after {budget_s}s")


def _remove_asset(sw, asset_id: str) -> None:
    """Delete the asset, then wait for not-found so its model can go next."""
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
    raise AssertionError("asset not gone 120 s after delete_asset")


def _remove_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _minted(value: str, label: str) -> str:
    """Return a service-minted id after checking it has the model's ID form."""
    assert SITEWISE_ID.match(value), f"{label} {value!r} is not a SiteWise ID"
    return value


def _not_found(bad: dict, entry_id: str, lookup: str) -> None:
    """The entry is refused as not found, its message naming the lookup form it failed."""
    code, message = bad[entry_id]
    assert code == "ResourceNotFoundException", f"{entry_id} refused with code {code!r}"
    assert message.startswith(lookup) and message.endswith(")"), (
        f"{entry_id} message {message!r} does not read {lookup!r}...')'")


def _split(resp) -> tuple[dict, dict]:
    good = {e["entryId"]: e for e in resp["successEntries"]}
    bad = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]}
    return good, bad


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A latest-value batch whose every entry is unresolvable still answers 200, refusing each
    entry under its own entryId; fixing one entry makes only that entry return its value.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-boiler-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _remove_model(sw, mid))
    _minted(model_id, "assetModelId")
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-boiler-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _remove_asset(sw, aid))
    _minted(asset_id, "assetId")
    _until_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    prop_id = _minted(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                      "property id")

    stamp = int(time.time()) - 120
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [{"value": {"doubleValue": 4.75}, "timestamp": {"timeInSeconds": stamp},
                            "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"seed write refused: {put['errorEntries']!r}"

    ghost_asset, ghost_prop = str(uuid.uuid4()), str(uuid.uuid4())
    alias = f"/sim2real/{ctx.unique_name('unbound-')}/pressure"
    refused_batch = [
        {"entryId": "no-such-asset", "assetId": ghost_asset, "propertyId": prop_id},
        {"entryId": "no-such-property", "assetId": asset_id, "propertyId": ghost_prop},
        {"entryId": "unbound-alias", "propertyAlias": alias},
    ]
    resp = sw.batch_get_asset_property_value(entries=refused_batch)
    good, bad = _split(resp)
    assert good == {}, f"no entry resolves, yet successEntries held {sorted(good)!r}"
    assert set(bad) == {"no-such-asset", "no-such-property", "unbound-alias"}, (
        f"errorEntries carried ids {sorted(bad)!r}, expected one per request entry")
    _not_found(bad, "no-such-asset", ID_LOOKUP)
    _not_found(bad, "no-such-property", ID_LOOKUP)
    _not_found(bad, "unbound-alias", ALIAS_LOOKUP)

    fixed = [dict(refused_batch[0], assetId=asset_id), *refused_batch[1:]]
    deadline = time.monotonic() + 90
    while True:
        good, bad = _split(sw.batch_get_asset_property_value(entries=fixed))
        if "no-such-asset" in good or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(good) == {"no-such-asset"}, f"corrected batch succeeded for {sorted(good)!r}"
    value = good["no-such-asset"]["assetPropertyValue"]
    assert (value["value"]["doubleValue"], value["timestamp"]["timeInSeconds"]) == (4.75, stamp), (
        f"corrected entry returned {value!r}, expected 4.75 at the seeded timestamp")
    assert set(bad) == {"no-such-property", "unbound-alias"}, (
        f"uncorrected entries refused as {sorted(bad)!r}, expected the two still unresolvable")
    _not_found(bad, "no-such-property", ID_LOOKUP)
    _not_found(bad, "unbound-alias", ALIAS_LOOKUP)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
