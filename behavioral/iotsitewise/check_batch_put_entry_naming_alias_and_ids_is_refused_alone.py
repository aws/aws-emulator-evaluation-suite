"""batch-put-entry-naming-alias-and-ids-is-refused-alone."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-entry-naming-alias-and-ids-is-refused-alone"
GROUP = "data-ingestion"
SERVICES = ["iotsitewise"]

_SETTLED = ("ACTIVE", "FAILED")


def _state_of(describe) -> str | None:
    """The resource's current state, or None once the service reports it not found."""
    try:
        return describe()["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_settled(describe, what: str, budget_s: float = 180.0) -> str | None:
    """Poll a SiteWise status until it leaves CREATING/UPDATING/PROPAGATING/DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _state_of(describe)
        if state is None or state in _SETTLED:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {state!r} after {budget_s}s")
        time.sleep(2)


def _until_gone(describe, what: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while _state_of(describe) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {budget_s}s after its delete")
        time.sleep(2)


def _remove(delete, describe, what: str) -> None:
    """Delete once the resource has settled, then wait until it reads as not found."""
    if _until_settled(describe, what) is None:
        return
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_gone(describe, what)


def _measured_asset(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement; both it and its model are torn down."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sw-model-"),
        assetModelProperties=[{"name": "reading", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]

    def model_state(mid=model_id):
        return sw.describe_asset_model(assetModelId=mid)["assetModelStatus"]

    ctx.on_cleanup(lambda mid=model_id: _remove(
        lambda: sw.delete_asset_model(assetModelId=mid), model_state, "asset model"))
    assert _until_settled(model_state, "asset model") == "ACTIVE", "asset model did not reach ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-sw-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def asset_state(aid=asset_id):
        return sw.describe_asset(assetId=aid)["assetStatus"]

    ctx.on_cleanup(lambda aid=asset_id: _remove(
        lambda: sw.delete_asset(assetId=aid), asset_state, "asset"))
    assert _until_settled(asset_state, "asset") == "ACTIVE", "asset did not reach ACTIVE"
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    assert [p["name"] for p in props] == ["reading"], f"asset properties were {props!r}"
    return asset_id, props[0]["id"]


def _tqv(seconds: int, value: float) -> dict:
    return {"timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
            "quality": "GOOD", "value": {"doubleValue": value}}


def _history(sw, asset_id: str, property_id: str, start: int, end: int) -> dict[int, float]:
    """Every stored value in [start, end], keyed by its timestamp in seconds."""
    pages = sw.get_paginator("get_asset_property_value_history").paginate(
        assetId=asset_id, propertyId=property_id, startDate=start, endDate=end)
    return {v["timestamp"]["timeInSeconds"]: v["value"]["doubleValue"]
            for page in pages for v in page["assetPropertyValueHistory"]}


def _history_with(sw, asset_id, property_id, start, end, expected: set[int],
                  budget_s: float = 90.0) -> dict[int, float]:
    """Poll the history until every timestamp in ``expected`` is readable."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _history(sw, asset_id, property_id, start, end)
        if expected <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"history still lacks {sorted(expected - set(seen))!r} after {budget_s}s: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entry naming a propertyAlias as well as assetId and propertyId is refused in errorEntries,
    with its timestamp, while a sibling entry naming only the ids in the same request is stored.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_PutAssetPropertyValueEntry.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, property_id = _measured_asset(ctx, sw)
    alias = "/" + ctx.unique_name("sim2real-sw-alias-")
    now = int(time.time())
    both_at = now - 900
    ids_at = now - 600

    reply = sw.batch_put_asset_property_value(entries=[
        {"entryId": "both", "assetId": asset_id, "propertyId": property_id, "propertyAlias": alias,
         "propertyValues": [_tqv(both_at, 5.25)]},
        {"entryId": "ids", "assetId": asset_id, "propertyId": property_id,
         "propertyValues": [_tqv(ids_at, 6.25)]},
    ])
    assert reply["errorEntries"] == [{"entryId": "both", "errors": [{
        "errorCode": "InvalidRequestException",
        "errorMessage": "Either an alias can be provided OR both property ID and asset ID. "
                        "All three cannot be provided.",
        "timestamps": [{"timeInSeconds": both_at, "offsetInNanos": 0}],
    }]}], f"errorEntries were {reply['errorEntries']!r}"

    stored = _history_with(sw, asset_id, property_id, both_at - 5, ids_at + 60, {ids_at})
    assert stored == {ids_at: 6.25}, (
        f"history holds {stored!r}; only the ids-only entry's value should be stored")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
