"""batch-history-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

# Well-formed for the nextToken pattern, but never handed out by the service.
FORGED = base64.b64encode(b"cursor-the-service-never-issued:page=2").decode()


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises with what came back."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop(delete, describe, *, budget_s: float = 40.0) -> None:
    """Delete, then read until the resource answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after the delete")
        time.sleep(2)


def _active(read, label: str, *, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = read()
        if status["state"] == "ACTIVE":
            return
        if status["state"] == "FAILED":
            raise AssertionError(f"{label} reached FAILED: {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} was {status['state']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory refuses a well-formed nextToken it never issued, while
    the token it did issue for the same request still resumes at the next point.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-forgedtok-model-"),
        assetModelProperties=[
            {"name": "flowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop(
        lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid)))
    _active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"], "model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-forgedtok-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop(
        lambda: sw.delete_asset(assetId=aid), lambda: sw.describe_asset(assetId=aid)))
    _active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    first = int(time.time()) - 900
    stamps = [first + 30 * i for i in range(4)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": float(i)}, "timestamp": {"timeInSeconds": t},
             "quality": "GOOD"} for i, t in enumerate(stamps)],
    }])
    assert put["errorEntries"] == [], f"ingest refused: {put['errorEntries']!r}"

    entries = [{
        "entryId": "flow", "assetId": asset_id, "propertyId": prop_id,
        "startDate": datetime.fromtimestamp(first - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(first + 300, tz=timezone.utc),
        "timeOrdering": "ASCENDING",
    }]

    deadline = time.monotonic() + 90
    while True:
        everything = sw.batch_get_asset_property_value_history(entries=entries)
        rows = [r for e in everything["successEntries"] for r in e["assetPropertyValueHistory"]]
        if len(rows) == len(stamps):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(rows)} of {len(stamps)} points readable after 90s")
        time.sleep(2)

    head = sw.batch_get_asset_property_value_history(entries=entries, maxResults=2)
    head_times = [r["timestamp"]["timeInSeconds"]
                  for e in head["successEntries"] for r in e["assetPropertyValueHistory"]]
    assert head_times == stamps[:2], f"first page held {head_times!r}, expected {stamps[:2]!r}"
    issued = head.get("nextToken")
    assert issued, f"a 2-point page of 4 stored points carried no nextToken: {head!r}"
    assert issued != FORGED, "the service issued exactly the forged token"

    got = _refusal(lambda: sw.batch_get_asset_property_value_history(
        entries=entries, maxResults=2, nextToken=FORGED))
    assert got == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was answered {got!r}")

    tail = sw.batch_get_asset_property_value_history(
        entries=entries, maxResults=2, nextToken=issued)
    tail_times = [r["timestamp"]["timeInSeconds"]
                  for e in tail["successEntries"] for r in e["assetPropertyValueHistory"]]
    assert tail_times == stamps[2:], (
        f"the issued token resumed at {tail_times!r}, expected {stamps[2:]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
