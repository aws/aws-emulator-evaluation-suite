"""batch-get-aggregates-rejects-unknown-entries-beside-empty-and-counted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-aggregates-rejects-unknown-entries-beside-empty-and-counted"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_ABSENT = "ResourceNotFoundException"


def _await(probe, finished, name, budget_s=240.0):
    """Probe until ``finished`` accepts the answer; raise with ``name`` and the last answer."""
    cutoff = time.monotonic() + budget_s
    while True:
        seen = probe()
        if finished(seen):
            return seen
        if time.monotonic() > cutoff:
            raise AssertionError(f"waited {budget_s:.0f}s for {name}; last {seen!r}")
        time.sleep(2.0)


def _safe_delete(action, ok_code):
    """Run a delete where only ``ok_code`` (already gone) is tolerated."""

    def perform():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != ok_code:
                raise

    return perform


def _asset_exists(sw, asset_id):
    try:
        sw.describe_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ABSENT:
            return False
        raise
    return True


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An aggregates batch refuses entries for an unknown asset or an unbound alias by entryId, while
    it answers a known property's bucket with its count, sum and average and an empty range with none.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyAggregates.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-swagg-model-"),
        assetModelProperties=[{"name": "Voltage", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_safe_delete(lambda: sw.delete_asset_model(assetModelId=model_id), _ABSENT))
    model_state = _await(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "the asset model to settle",
    )
    assert model_state == "ACTIVE", f"asset model reached {model_state!r}, expected 'ACTIVE'"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-swagg-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def retire_asset(aid=asset_id):
        _safe_delete(lambda: sw.delete_asset(assetId=aid), _ABSENT)()
        # The model delete runs after this and needs the asset fully gone.
        _await(lambda: _asset_exists(sw, aid), lambda exists: not exists, "the asset to be deleted", 180.0)

    ctx.on_cleanup(retire_asset)
    asset = _await(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "the asset to settle",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset reached {asset['assetStatus']!r}"
    property_id = asset["assetProperties"][0]["id"]

    minute = (int(time.time()) - 1500) // 60 * 60
    samples = [230.0, 231.0, 235.0, 236.0]
    put = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "volts",
                "assetId": asset_id,
                "propertyId": property_id,
                "propertyValues": [
                    {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": minute + 3 + 12 * i}, "quality": "GOOD"}
                    for i, v in enumerate(samples)
                ],
            }
        ]
    )
    assert put["errorEntries"] == [], f"sample write refused: {put['errorEntries']!r}"

    stray_asset = str(uuid.uuid4())
    alias = f"/sim2real/{ctx.unique_name('substation')}/feeder/voltage"
    shared = {"aggregateTypes": ["COUNT", "SUM", "AVERAGE"], "resolution": "1m"}
    batch = [
        {"entryId": "bucket", "assetId": asset_id, "propertyId": property_id,
         "startDate": minute, "endDate": minute + 60, **shared},
        {"entryId": "quiet-hour", "assetId": asset_id, "propertyId": property_id,
         "startDate": minute - 7200, "endDate": minute - 3600, **shared},
        {"entryId": "stray-asset", "assetId": stray_asset, "propertyId": property_id,
         "startDate": minute, "endDate": minute + 60, **shared},
        {"entryId": "stray-alias", "propertyAlias": alias,
         "startDate": minute, "endDate": minute + 60, **shared},
    ]
    # Each refusal names the property it could not find, echoing the ids or alias the entry sent.
    reasons = {
        "stray-asset": (property_id, stray_asset),
        "stray-alias": (alias,),
    }

    def counted(resp):
        for e in resp["successEntries"]:
            if e["entryId"] == "bucket" and e["aggregatedValues"]:
                return e["aggregatedValues"][0]["value"].get("count") == float(len(samples))
        return False

    resp = _await(lambda: sw.batch_get_asset_property_aggregates(entries=batch), counted,
                  "the bucket to count every sample")
    answered = {e["entryId"]: e for e in resp["successEntries"]}
    refused = {e["entryId"]: e for e in resp["errorEntries"]}

    assert set(answered) == {"bucket", "quiet-hour"}, f"answered {sorted(answered)!r}, expected bucket and quiet-hour"
    buckets = answered["bucket"]["aggregatedValues"]
    assert len(buckets) == 1, f"expected one 1m bucket, got {len(buckets)}: {buckets!r}"
    value = buckets[0]["value"]
    assert value.get("sum") == sum(samples), f"sum {value.get('sum')!r}, expected {sum(samples)}"
    assert value.get("average") == sum(samples) / len(samples), (
        f"average {value.get('average')!r}, expected {sum(samples) / len(samples)}"
    )
    # startDate is exclusive and endDate inclusive, so the one bucket lies in (minute, minute + 60].
    stamp = int(buckets[0]["timestamp"].timestamp())
    assert minute < stamp <= minute + 60, (
        f"bucket timestamp epoch {stamp} outside the requested range ({minute}, {minute + 60}]"
    )
    assert answered["quiet-hour"]["aggregatedValues"] == [], (
        f"a range with no data answered {answered['quiet-hour']['aggregatedValues']!r}, expected []"
    )

    assert set(refused) == set(reasons), f"refused {sorted(refused)!r}, expected {sorted(reasons)!r}"
    for entry_id, echoed in reasons.items():
        code, message = refused[entry_id]["errorCode"], refused[entry_id]["errorMessage"]
        assert code == _ABSENT, f"{entry_id!r} refused with {code!r}, expected {_ABSENT!r}"
        assert message.startswith("Property not found ("), (
            f"{entry_id!r} message {message!r} does not start with 'Property not found ('"
        )
        absent = [value for value in echoed if value not in message]
        assert not absent, f"{entry_id!r} message {message!r} does not echo {absent!r}"
    assert resp["skippedEntries"] == [], f"skippedEntries {resp['skippedEntries']!r}, expected []"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
