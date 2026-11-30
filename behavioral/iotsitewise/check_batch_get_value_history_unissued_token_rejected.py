"""batch-get-value-history-unissued-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

# well-formed for the token pattern, but never issued by the service
_FORGED = "c2ltMnJlYWwtdG9rZW4tbmV2ZXItaXNzdWVk"


def _until(read, ok, *, what: str, budget_s: float = 240.0):
    """Re-read until ``ok(value)``; the wait backs off from 2 s and raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _missing_is_fine(sw, undo) -> bool:
    """Run ``undo``; False when the resource was already gone, any other error raises."""
    try:
        undo()
    except sw.exceptions.ResourceNotFoundException:
        return False
    return True


def _asset_state(sw, asset_id):
    try:
        return sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _sensor(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement: (asset id, property id)."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sensor-model-"),
        assetModelProperties=[{"name": "Level", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _missing_is_fine(
        sw, lambda: sw.delete_asset_model(assetModelId=m)))
    model_state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what="asset model terminal state")
    assert model_state == "ACTIVE", f"asset model settled in {model_state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-sensor-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop(a=asset_id):
        if _missing_is_fine(sw, lambda: sw.delete_asset(assetId=a)):
            # the model refuses deletion while one of its assets still exists
            _until(lambda: _asset_state(sw, a), lambda s: s == "ABSENT", what="asset deletion")

    ctx.on_cleanup(_drop)
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   what="asset terminal state")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected ACTIVE"
    return asset_id, sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]


def _points(resp) -> list:
    hits = [e for e in resp["successEntries"] if e["entryId"] == "level"]
    return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
            for e in hits for p in e["assetPropertyValueHistory"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory refuses a nextToken it never issued with
    InvalidRequestException, while the token it issued for the same entries returns the next page.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor(ctx, sw)

    minute = (int(time.time()) - 660) // 60 * 60
    written = [(minute + 11, 3.25), (minute + 29, 3.75)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "level", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in written],
    }])
    assert put["errorEntries"] == [], f"the write reported per-entry errors: {put['errorEntries']!r}"

    entries = [{"entryId": "level", "assetId": asset_id, "propertyId": prop_id,
                "startDate": minute, "endDate": minute + 60, "timeOrdering": "ASCENDING"}]
    _until(lambda: _points(sw.batch_get_asset_property_value_history(entries=entries,
                                                                     maxResults=50)),
           lambda pts: pts == written, what="both written points visible")

    first = sw.batch_get_asset_property_value_history(entries=entries, maxResults=1)
    assert _points(first) == written[:1], f"page 1 held {_points(first)!r}, expected {written[:1]!r}"
    issued = first.get("nextToken")
    assert issued, f"a one-point page over two points carried no nextToken: {first!r}"

    got = _refused(lambda: sw.batch_get_asset_property_value_history(
        entries=entries, maxResults=1, nextToken=_FORGED))
    assert got == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was refused as {got!r}"
    )

    second = sw.batch_get_asset_property_value_history(
        entries=entries, maxResults=1, nextToken=issued)
    assert _points(second) == written[1:], (
        f"the issued token's page held {_points(second)!r}, expected {written[1:]!r}"
    )
    assert "nextToken" not in second, f"the last page still carried a token: {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
