"""batch-history-every-entry-refused-still-answers."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-every-entry-refused-still-answers"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_READINGS = (4.0, 8.5)
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped_id(value: str, what: str) -> str:
    """Return ``value`` once it matches the model's 36-character lowercase uuid ID shape."""
    assert isinstance(value, str) and _ID_SHAPE.fullmatch(value), (
        f"{what} is not a 36-character uuid: {value!r}"
    )
    return value


def _gone_on(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only ``codes`` as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return runner


def _await_state(read, want: str, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` for a status state until it is ``want``; FAILED or timeout raises."""
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = read()
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{what} reached FAILED while waiting for {want}")
        time.sleep(2)
    raise AssertionError(f"{what} stayed {state!r}, never {want!r}, within {budget_s}s")


def _drop_asset(sw, asset_id: str) -> None:
    """Delete the asset and wait until it reads not-found, so its model can then go."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset still readable 180s after its delete")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A history batch in which every entry names a property the asset lacks is answered with
    one error entry per entryId and no success entry; the same entries fixed then succeed.
    """
    sw = ctx.client("iotsitewise")
    model_id = _shaped_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bha-model-"),
        assetModelProperties=[
            {"name": "pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"], "CreateAssetModel assetModelId")
    ctx.on_cleanup(_gone_on(lambda m=model_id: sw.delete_asset_model(assetModelId=m),
                            "ResourceNotFoundException"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)
                 ["assetModelStatus"]["state"], "ACTIVE", "asset model")
    asset_id = _shaped_id(
        sw.create_asset(assetName=ctx.unique_name("sim2real-bha-asset-"),
                        assetModelId=model_id, tags={"sim2real": CHECK})["assetId"],
        "CreateAsset assetId",
    )
    ctx.on_cleanup(lambda a=asset_id: _drop_asset(sw, a))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                 "ACTIVE", "asset")
    prop_id = _shaped_id(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                         "DescribeAsset property id")

    base = int(time.time()) - 900
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": base + 30 * i},
             "quality": "GOOD"}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    wrong = {"first": str(uuid.uuid4()), "second": str(uuid.uuid4())}
    span = {"startDate": base - 60, "endDate": base + 600}
    bad = [{"entryId": k, "assetId": asset_id, "propertyId": v, **span} for k, v in wrong.items()]
    refused = sw.batch_get_asset_property_value_history(entries=bad)
    assert refused["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"an all-refused batch answered HTTP {refused['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert refused["successEntries"] == [], f"success entries: {refused['successEntries']!r}"
    assert refused["skippedEntries"] == [], f"skipped entries: {refused['skippedEntries']!r}"
    errors = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in refused["errorEntries"]}
    assert len(refused["errorEntries"]) == 2, f"error entries: {refused['errorEntries']!r}"
    assert set(errors) == set(wrong), f"refused entry ids: {sorted(errors)!r}"
    for entry, (code, message) in errors.items():
        assert code == "ResourceNotFoundException", f"entry {entry!r} answered code {code!r}"
        expected = f"Property not found (Property Id = {wrong[entry]}, Asset Id = {asset_id})"
        assert message == expected, (
            f"entry {entry!r} answered message {message!r}, expected {expected!r}"
        )

    fixed = [{"entryId": k, "assetId": asset_id, "propertyId": prop_id, **span} for k in wrong]
    deadline = time.monotonic() + 120
    while True:
        good = sw.batch_get_asset_property_value_history(entries=fixed)
        seen = {e["entryId"]: [p["value"]["doubleValue"] for p in e["assetPropertyValueHistory"]]
                for e in good["successEntries"]}
        if all(len(seen.get(k, [])) == len(_READINGS) for k in wrong):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the corrected batch never returned every reading: {good!r}")
        time.sleep(2)
    assert good["errorEntries"] == [], f"the corrected batch refused: {good['errorEntries']!r}"
    for entry in wrong:
        assert sorted(seen[entry]) == sorted(_READINGS), f"{entry!r} returned {seen[entry]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
