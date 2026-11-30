"""batch-put-every-entry-refused-answers-with-error-entries."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-every-entry-refused-answers-with-error-entries"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_EIGHT_DAYS_S = 8 * 24 * 3600
_SITEWISE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone_or_raise(fn, *not_found):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _wait_state(read, wanted, what, budget_s=240.0):
    """Poll ``read()`` for a status dict until its state is ``wanted``; FAILED stops the wait."""
    deadline = time.monotonic() + budget_s
    while True:
        status = read()
        if status["state"] == wanted:
            return
        if status["state"] == "FAILED":
            raise AssertionError(f"{what} reached FAILED: {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status['state']!r} after {budget_s}s")
        time.sleep(2.0)


def _drop_asset(sw, asset_id):
    _gone_or_raise(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")
    deadline = time.monotonic() + 50.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("asset still readable 50s after its delete")
        time.sleep(2.0)


def _history(sw, asset_id, prop_id, start, end):
    out = []
    kwargs = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end}
    while True:
        page = sw.get_asset_property_value_history(**kwargs)
        out.extend(page["assetPropertyValueHistory"])
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _server_clock(errors):
    """The service's current time, quoted in parentheses at the end of a range refusal."""
    assert len(errors) == 1, f"expected one error for the stale entry, got {errors!r}"
    message = errors[0][1]
    _, sep, tail = message.rpartition(" (")
    assert sep and tail.endswith(").") and tail[:-2].isdigit(), (
        f"the range refusal does not end by quoting the current time: {message!r}")
    return int(tail[:-2])


def _tqv(value, ts):
    return {"value": {"doubleValue": value},
            "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0}, "quality": "GOOD"}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch whose every entry is refused still answers 200, naming each entry's own code,
    message and refused timestamps in errorEntries, and stores none of its values.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-refall-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _gone_or_raise(
        lambda: sw.delete_asset_model(assetModelId=model_id), "ResourceNotFoundException"))
    assert _SITEWISE_ID.fullmatch(model_id), f"model id has the wrong shape: {len(model_id)} chars"
    _wait_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                "ACTIVE", "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]
    assert _SITEWISE_ID.fullmatch(prop_id), f"property id has the wrong shape: {len(prop_id)} chars"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-refall-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda: _drop_asset(sw, asset_id))
    assert _SITEWISE_ID.fullmatch(asset_id), f"asset id has the wrong shape: {len(asset_id)} chars"
    _wait_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "ACTIVE", "asset")

    now = int(time.time())
    accepted_ts = now - 120
    control = sw.batch_put_asset_property_value(entries=[
        {"entryId": "accepted", "assetId": asset_id, "propertyId": prop_id,
         "propertyValues": [_tqv(41.25, accepted_ts)]},
    ])
    assert control["errorEntries"] == [], (
        f"the in-range entry on a live asset was refused: {control['errorEntries']!r}")

    deadline = time.monotonic() + 90.0
    while True:
        stored = _history(sw, asset_id, prop_id, now - _EIGHT_DAYS_S - 3600, now + 60)
        if stored:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the accepted value never appeared in the property history")
        time.sleep(2.0)

    stale_ts = now - _EIGHT_DAYS_S
    missing_asset = str(uuid.uuid4())
    refused = sw.batch_put_asset_property_value(entries=[
        {"entryId": "stale", "assetId": asset_id, "propertyId": prop_id,
         "propertyValues": [_tqv(7.0, stale_ts)]},
        {"entryId": "orphan", "assetId": missing_asset, "propertyId": prop_id,
         "propertyValues": [_tqv(8.0, accepted_ts)]},
    ])
    by_id = {e["entryId"]: e["errors"] for e in refused["errorEntries"]}
    assert sorted(by_id) == ["orphan", "stale"], (
        f"errorEntries name {sorted(by_id)!r}, expected both request entries: {refused!r}")
    assert len(refused["errorEntries"]) == 2, (
        f"expected one error entry per refused entry, got {refused['errorEntries']!r}")

    stale = [(e["errorCode"], e["errorMessage"], e["timestamps"]) for e in by_id["stale"]]
    server_now = _server_clock(stale)
    assert abs(server_now - now) <= 600, (
        f"the refusal quotes a current time {server_now} far from the caller's clock {now}")
    assert stale == [(
        "TimestampOutOfRangeException",
        f"Value '{stale_ts}' at 'timeInSeconds' failed to satisfy constraint: Member must be"
        f" within 604800 seconds before and 600 seconds after the current timestamp"
        f" ({server_now}).",
        [{"timeInSeconds": stale_ts, "offsetInNanos": 0}],
    )], f"the stale entry's errors were {stale!r}"

    orphan = [(e["errorCode"], e["errorMessage"], e["timestamps"]) for e in by_id["orphan"]]
    assert orphan == [(
        "ResourceNotFoundException",
        f"Property not found (Property Id = {prop_id}, Asset Id = {missing_asset})",
        [{"timeInSeconds": accepted_ts, "offsetInNanos": 0}],
    )], f"the orphan entry's errors were {orphan!r}"

    after = _history(sw, asset_id, prop_id, now - _EIGHT_DAYS_S - 3600, now + 60)
    values = [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"]) for p in after]
    assert values == [(accepted_ts, 41.25)], (
        f"the property history holds {values!r}; the refused batch must store nothing")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
