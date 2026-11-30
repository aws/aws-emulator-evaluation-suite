"""batch-put-refused-entries-keyed-by-entry-id-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-refused-entries-keyed-by-entry-id-rejected"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_WEEK_PLUS_DAY_S = 8 * 86400
_ID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _undo(fn):
    """Cleanup step: a missing resource is already gone, every other failure raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_active(read_status, name, budget_s=240.0):
    limit = time.monotonic() + budget_s
    while True:
        st = read_status()
        if st["state"] == "ACTIVE":
            return
        if st["state"] == "FAILED":
            raise AssertionError(f"{name} entered FAILED: {st!r}")
        if time.monotonic() > limit:
            raise AssertionError(f"{name} is {st['state']!r} after {budget_s}s")
        time.sleep(2.0)


def _delete_asset_and_wait(sw, asset_id):
    _undo(lambda: sw.delete_asset(assetId=asset_id))
    limit = time.monotonic() + 50.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError("asset survived 50s past DeleteAsset")
        time.sleep(2.0)


def _points(sw, asset_id, prop_id, start, end):
    """Every (seconds, value) the property history holds in [start, end], across pages."""
    args = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end}
    seen = []
    while True:
        page = sw.get_asset_property_value_history(**args)
        seen += [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                 for p in page["assetPropertyValueHistory"]]
        if "nextToken" not in page:
            return sorted(seen)
        args["nextToken"] = page["nextToken"]


def _clock_in(errors):
    """Pull the service clock out of the one range refusal an entry carries."""
    assert len(errors) == 1, f"the stale entry should carry one error, got {errors!r}"
    msg = errors[0][1]
    digits = msg.removesuffix(").").rsplit("(", 1)[-1]
    assert msg.endswith(").") and digits.isdigit(), f"the refusal quotes no clock: {msg!r}"
    return int(digits)


def _value(v, ts):
    return {"value": {"doubleValue": v}, "quality": "GOOD",
            "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each refused entry of a mixed batch is reported under its own entryId with its own reason,
    and without partial entry processing one stale value keeps its whole entry out of the history.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-keyed-model-"),
        assetModelProperties=[
            {"name": "Flow", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Level", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _undo(lambda: sw.delete_asset_model(assetModelId=model_id)))
    assert _ID_PATTERN.fullmatch(model_id), "assetModelId does not match the documented UUID form"
    _await_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    props = {p["name"]: p["id"]
             for p in sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]}
    assert sorted(props) == ["Flow", "Level"], f"the model lists properties {sorted(props)!r}"
    assert all(_ID_PATTERN.fullmatch(v) for v in props.values()), (
        "a property id does not match the documented UUID form")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-keyed-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda: _delete_asset_and_wait(sw, asset_id))
    assert _ID_PATTERN.fullmatch(asset_id), "assetId does not match the documented UUID form"
    _await_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    now = int(time.time())
    fresh_a, fresh_b, stale = now - 200, now - 100, now - _WEEK_PLUS_DAY_S
    absent_asset = str(uuid.uuid4())
    resp = sw.batch_put_asset_property_value(entries=[
        {"entryId": "first-orphan", "assetId": absent_asset, "propertyId": props["Flow"],
         "propertyValues": [_value(1.0, fresh_a)]},
        {"entryId": "second-flow", "assetId": asset_id, "propertyId": props["Flow"],
         "propertyValues": [_value(11.0, fresh_a), _value(12.0, fresh_b)]},
        {"entryId": "third-level", "assetId": asset_id, "propertyId": props["Level"],
         "propertyValues": [_value(5.0, fresh_b), _value(6.0, stale)]},
    ])
    keyed = {e["entryId"]: [(x["errorCode"], x["errorMessage"], x["timestamps"])
                            for x in e["errors"]] for e in resp["errorEntries"]}
    assert sorted(keyed) == ["first-orphan", "third-level"], (
        f"errorEntries named {sorted(keyed)!r}; only the orphan and the stale entry are refused")
    assert len(resp["errorEntries"]) == 2, f"duplicate error entries: {resp['errorEntries']!r}"

    assert keyed["first-orphan"] == [(
        "ResourceNotFoundException", f"Property not found (Property Id = {props['Flow']}, Asset Id = {absent_asset})",
        [{"timeInSeconds": fresh_a, "offsetInNanos": 0}],
    )], f"the orphan entry's errors were {keyed['first-orphan']!r}"
    service_now = _clock_in(keyed["third-level"])
    assert abs(service_now - now) <= 600, (
        f"the stale refusal quotes {service_now} as now, the caller's clock read {now}")
    assert keyed["third-level"] == [(
        "TimestampOutOfRangeException",
        f"Value '{stale}' at 'timeInSeconds' failed to satisfy constraint: Member must be within"
        f" 604800 seconds before and 600 seconds after the current timestamp ({service_now}).",
        [{"timeInSeconds": stale, "offsetInNanos": 0}],
    )], f"the stale entry's errors were {keyed['third-level']!r}"

    window = (stale - 3600, now + 60)
    limit = time.monotonic() + 90.0
    while True:
        flow = _points(sw, asset_id, props["Flow"], *window)
        if flow == [(fresh_a, 11.0), (fresh_b, 12.0)]:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"the accepted entry's history is {flow!r}")
        time.sleep(2.0)
    level = _points(sw, asset_id, props["Level"], *window)
    assert level == [], (
        f"the entry refused for a stale value still stored {level!r}; its whole entry must fail")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
