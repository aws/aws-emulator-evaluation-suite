"""batch-get-asset-property-value-history-error-entries-follow-entry-ids."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-error-entries-follow-entry-ids"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

ID_FORM = re.compile(
    r"^(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
NOT_FOUND_BY_IDS = "Property not found (Property Id = "


def _wait_state(read, *, what: str, budget_s: float = 180.0) -> dict:
    """Poll ``read()`` until its status state is ACTIVE; FAILED or the deadline raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = read()
        if last["state"] == "ACTIVE":
            return last
        if last["state"] == "FAILED":
            raise AssertionError(f"{what} reached FAILED: {last!r}")
        time.sleep(2)
    raise AssertionError(f"{what} not ACTIVE after {budget_s}s; last status {last!r}")


def _drop_asset(sw, asset_id: str) -> None:
    """Delete the asset and wait until a describe answers not-found."""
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
    raise AssertionError("asset still present 120 s after its delete")


def _drop_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _id_shaped(value: str, name: str) -> None:
    """An id the service returned has the model's 36-character ID form."""
    assert ID_FORM.match(value), f"{name} {value!r} is not ID-shaped"


def _refused_not_found(refused: dict, entry_id: str) -> None:
    """The entry is refused as a missing asset property, named by its id lookup."""
    code, message = refused[entry_id]
    assert code == "ResourceNotFoundException", f"{entry_id} refused with code {code!r}"
    assert message.startswith(NOT_FOUND_BY_IDS) and message.endswith(")"), (
        f"{entry_id} message {message!r} is not the by-id not-found form")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A history batch refuses each unresolvable entry under the entryId the caller gave it,
    while the resolvable entries in the same request return their own series, empty or not.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-model-"),
        assetModelProperties=[
            {"name": "Torque", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Rpm", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    _id_shaped(model_id, "assetModelId")
    _wait_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                what="asset model")

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-pump-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _id_shaped(asset_id, "assetId")
    _wait_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], what="asset")
    props = {p["name"]: p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    torque, rpm = props["Torque"], props["Rpm"]
    _id_shaped(torque, "Torque property id")
    _id_shaped(rpm, "Rpm property id")

    base = int(time.time()) - 900
    readings = [(base + 60, 11.25), (base + 120, 12.5), (base + 180, 13.75)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "torque-seed", "assetId": asset_id, "propertyId": torque,
        "propertyValues": [{"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t},
                            "quality": "GOOD"} for t, v in readings],
    }])
    assert put["errorEntries"] == [], f"seed write refused: {put['errorEntries']!r}"

    window = {"startDate": base, "endDate": base + 600}
    ghost_asset, ghost_prop = str(uuid.uuid4()), str(uuid.uuid4())
    entries = [
        {"entryId": "z-missing-asset", "assetId": ghost_asset, "propertyId": torque, **window},
        {"entryId": "a-torque", "assetId": asset_id, "propertyId": torque, **window},
        {"entryId": "m-missing-property", "assetId": asset_id, "propertyId": ghost_prop, **window},
        {"entryId": "b-rpm", "assetId": asset_id, "propertyId": rpm, **window},
    ]

    deadline = time.monotonic() + 120
    while True:
        resp = sw.batch_get_asset_property_value_history(entries=entries)
        ok = {e["entryId"]: e["assetPropertyValueHistory"] for e in resp["successEntries"]}
        if len(ok.get("a-torque", [])) == len(readings) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert set(ok) == {"a-torque", "b-rpm"}, (
        f"successEntries carried ids {sorted(ok)!r}, expected a-torque and b-rpm")
    got = [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"]) for p in ok["a-torque"]]
    assert got == readings, f"a-torque history {got!r}, expected the seeded {readings!r}"
    assert ok["b-rpm"] == [], f"b-rpm has no data but returned {ok['b-rpm']!r}"

    refused = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]}
    assert set(refused) == {"z-missing-asset", "m-missing-property"}, (
        f"errorEntries carried ids {sorted(refused)!r}, expected the two unresolvable entries")
    _refused_not_found(refused, "z-missing-asset")
    _refused_not_found(refused, "m-missing-property")
    skipped = {e["entryId"] for e in resp["skippedEntries"]}
    assert not skipped & set(refused), f"refused entries also listed as skipped: {skipped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
