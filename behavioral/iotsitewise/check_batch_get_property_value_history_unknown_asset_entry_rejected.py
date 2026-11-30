"""batch-get-property-value-history-unknown-asset-entry-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-property-value-history-unknown-asset-entry-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_TAGS = {"sim2real": CHECK}
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PREFIX = "Property not found (Property Id = "
_SUFFIX = ")"


def _await_state(read, want: str, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` (a status state) until it equals ``want``; FAILED or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{label} reached FAILED while waiting for {want}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s, wanted {want}")
        time.sleep(2)


def _delete_and_wait(delete, read, label: str, budget_s: float = 60.0) -> None:
    """Issue ``delete()`` and poll ``read()`` until ResourceNotFoundException; others raise."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


def _id(value: str, label: str) -> str:
    """``value`` once it has the service's lowercase UUID id shape; any other shape raises."""
    assert _ID.fullmatch(value), f"{label} id {value!r} is not a lowercase UUID"
    return value


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch history entry naming an asset that does not exist is reported in errorEntries as
    ResourceNotFoundException, while its sibling entry on a real property returns its point.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")

    model_id = _id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bhx-model-"),
        assetModelProperties=[
            {"name": "Flow", "dataType": "DOUBLE", "unit": "L/s", "type": {"measurement": {}}},
        ],
        tags=_TAGS,
    )["assetModelId"], "asset model")
    ctx.on_cleanup(lambda m=model_id: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m), "asset model"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
                 "ACTIVE", "asset model")

    asset_id = _id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-bhx-asset-"), assetModelId=model_id, tags=_TAGS
    )["assetId"], "asset")
    ctx.on_cleanup(lambda a=asset_id: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a),
        lambda: sw.describe_asset(assetId=a), "asset"))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"], "ACTIVE", "asset")

    prop_id = _id(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"], "property")
    stamp = int(time.time()) - 300
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": 7.5}, "timestamp": {"timeInSeconds": stamp}, "quality": "GOOD"}
        ],
    }])
    assert put["errorEntries"] == [], f"seeding the point was refused: {put['errorEntries']!r}"

    window = {"startDate": stamp - 60, "endDate": stamp + 60}
    missing = str(uuid.uuid4())
    entries = [
        {"entryId": "real", "assetId": asset_id, "propertyId": prop_id, **window},
        {"entryId": "ghost", "assetId": missing, "propertyId": prop_id, **window},
    ]
    deadline = time.monotonic() + 120
    while True:
        resp = sw.batch_get_asset_property_value_history(entries=entries)
        ok = {e["entryId"]: e["assetPropertyValueHistory"] for e in resp["successEntries"]}
        if ok.get("real"):
            break
        assert time.monotonic() < deadline, f"the real entry returned no point within 120s: {resp!r}"
        time.sleep(2)

    values = [p["value"]["doubleValue"] for p in ok["real"]]
    assert values == [7.5], f"the real entry returned values {values!r}, expected [7.5]"
    assert "ghost" not in ok, f"the unknown-asset entry was answered as a success: {ok['ghost']!r}"
    errors = [(e["entryId"], e["errorCode"]) for e in resp["errorEntries"]]
    assert errors == [("ghost", "ResourceNotFoundException")], (
        f"errorEntries were {errors!r}, expected only the unknown-asset entry as ResourceNotFoundException"
    )
    message = resp["errorEntries"][0]["errorMessage"]
    assert message.startswith(_PREFIX) and message.endswith(_SUFFIX), (
        f"the unknown-asset entry's message {message!r} is not a property-not-found message"
    )
    quoted = message[len(_PREFIX):-len(_SUFFIX)]
    assert quoted == f"{prop_id}, Asset Id = {missing}", (
        f"the message quoted {quoted!r}, not the requested property and asset"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
