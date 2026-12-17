"""average-aggregate-of-a-string-property-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "average-aggregate-of-a-string-property-rejected"
GROUP = "aggregates"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what: str) -> str:
    """``value`` when it has the lowercase UUID form SiteWise gives its ids; otherwise a failure."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} does not have the UUID form: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 30.0))


def _until_active(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} settled FAILED")
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {state!r}, never ACTIVE")
        time.sleep(2)


def _until_gone(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} was still readable after its delete")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """An average over a STRING property is refused naming COUNT as allowed, while a count over it
    and an average over a DOUBLE property of the same asset and window answer from the readings.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/query-industrial-data.html
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-agg-model-"),
        assetModelProperties=[
            {"name": "Speed", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Mode", "dataType": "STRING", "type": {"measurement": {}}},
        ],
        tags=tag,
    )["assetModelId"]
    _uuid(model_id, "the asset model id")

    def drop_model() -> None:
        sw.delete_asset_model(assetModelId=model_id)
        _until_gone(ctx, lambda: sw.describe_asset_model(assetModelId=model_id), "the asset model")

    ctx.on_cleanup(_teardown(drop_model, "ResourceNotFoundException"))
    _until_active(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
        "the asset model",
    )

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-agg-asset-"), assetModelId=model_id, tags=tag
    )["assetId"]
    _uuid(asset_id, "the asset id")

    def drop_asset() -> None:
        sw.delete_asset(assetId=asset_id)
        _until_gone(ctx, lambda: sw.describe_asset(assetId=asset_id), "the asset")

    ctx.on_cleanup(_teardown(drop_asset, "ResourceNotFoundException"))
    _until_active(ctx, lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "the asset")
    props = {
        p["name"]: _uuid(p["id"], f"the id of property {p['name']}")
        for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
    }
    assert set(props) == {"Speed", "Mode"}, f"asset properties were {sorted(props)!r}"
    assert props["Speed"] != props["Mode"], "both properties carry one id"

    # Readings sit inside one closed minute bucket so a 1m aggregate holds exactly them.
    minute = (int(time.time()) // 60 - 3) * 60
    stamps = [minute + 10, minute + 30]
    speeds = [4.0, 8.0]
    answer = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "speed",
                "assetId": asset_id,
                "propertyId": props["Speed"],
                "propertyValues": [
                    {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
                    for t, v in zip(stamps, speeds)
                ],
            },
            {
                "entryId": "mode",
                "assetId": asset_id,
                "propertyId": props["Mode"],
                "propertyValues": [
                    {"value": {"stringValue": m}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
                    for t, m in zip(stamps, ("IDLE", "RUN"))
                ],
            },
        ]
    )
    assert answer["errorEntries"] == [], f"the readings were refused: {answer['errorEntries']!r}"

    def aggregate(prop: str, kind: str) -> list:
        return sw.get_asset_property_aggregates(
            assetId=asset_id,
            propertyId=props[prop],
            aggregateTypes=[kind],
            resolution="1m",
            startDate=minute,
            endDate=minute + 60,
            qualities=["GOOD"],
        )["aggregatedValues"]

    stop = _stop_at(ctx, 180.0)
    buckets = aggregate("Speed", "AVERAGE")
    while not buckets:
        if time.monotonic() > stop:
            raise AssertionError("the DOUBLE property never answered an average")
        time.sleep(2)
        buckets = aggregate("Speed", "AVERAGE")
    means = [b["value"].get("average") for b in buckets]
    assert means == [sum(speeds) / len(speeds)], (
        f"the DOUBLE property averaged to {means!r}, expected [{sum(speeds) / len(speeds)!r}]"
    )

    got = _refusal(lambda: aggregate("Mode", "AVERAGE"))
    want = (
        "InvalidRequestException",
        "Aggregate type AVERAGE is not implemented for property data type STRING. "
        "The following aggregate types are allowed: [COUNT]",
    )
    assert got == want, f"an average over the STRING property gave {got!r}, expected {want!r}"

    stop = _stop_at(ctx, 120.0)
    counted = aggregate("Mode", "COUNT")
    while not counted:
        if time.monotonic() > stop:
            raise AssertionError("the STRING property never answered a count")
        time.sleep(2)
        counted = aggregate("Mode", "COUNT")
    counts = [b["value"].get("count") for b in counted]
    assert counts == [float(len(stamps))], (
        f"the STRING property counted {counts!r}, expected [{float(len(stamps))!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
