"""batch-get-property-value-history-pages-across-entries."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-property-value-history-pages-across-entries"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_TAGS = {"sim2real": CHECK}
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _seconds(point: dict) -> int:
    return point["timestamp"]["timeInSeconds"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With maxResults 2 the batch history read pages through two properties' points: no page holds
    more than 2 points, and the pages together return each entry's points once, in ascending order.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")

    model_id = _id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bh-model-"),
        assetModelProperties=[
            {"name": "Temperature", "dataType": "DOUBLE", "unit": "C", "type": {"measurement": {}}},
            {"name": "Pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}},
        ],
        tags=_TAGS,
    )["assetModelId"], "asset model")
    ctx.on_cleanup(lambda m=model_id: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m), "asset model"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
                 "ACTIVE", "asset model")

    asset_id = _id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-bh-asset-"), assetModelId=model_id, tags=_TAGS
    )["assetId"], "asset")
    ctx.on_cleanup(lambda a=asset_id: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a),
        lambda: sw.describe_asset(assetId=a), "asset"))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"], "ACTIVE", "asset")

    props = {p["name"]: _id(p["id"], p["name"]) for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    base = int(time.time()) - 600
    series = {
        "temp": (props["Temperature"], [(base + i, 20.0 + i) for i in range(5)]),
        "pres": (props["Pressure"], [(base + 10 * i, 100.0 + i) for i in range(3)]),
    }
    put = sw.batch_put_asset_property_value(entries=[
        {
            "entryId": entry,
            "assetId": asset_id,
            "propertyId": pid,
            "propertyValues": [
                {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
                for t, v in points
            ],
        }
        for entry, (pid, points) in series.items()
    ])
    assert put["errorEntries"] == [], f"seeding the history was refused: {put['errorEntries']!r}"

    window = {"startDate": base - 1, "endDate": base + 60, "timeOrdering": "ASCENDING"}
    for entry, (pid, points) in series.items():
        deadline = time.monotonic() + 120
        while True:
            got = sw.get_asset_property_value_history(
                assetId=asset_id, propertyId=pid, maxResults=20, **window
            )["assetPropertyValueHistory"]
            if len(got) >= len(points):
                break
            assert time.monotonic() < deadline, (
                f"{entry}: {len(got)} of {len(points)} points readable after 120s"
            )
            time.sleep(2)

    entries = [
        {"entryId": entry, "assetId": asset_id, "propertyId": pid, **window}
        for entry, (pid, _) in series.items()
    ]
    collected: dict[str, list[dict]] = {entry: [] for entry in series}
    page_sizes: list[int] = []
    token = None
    for _ in range(10):
        kwargs = {"entries": entries, "maxResults": 2}
        if token:
            kwargs["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**kwargs)
        assert page["errorEntries"] == [], f"a history page reported errors {page['errorEntries']!r}"
        size = 0
        for success in page["successEntries"]:
            collected[success["entryId"]].extend(success["assetPropertyValueHistory"])
            size += len(success["assetPropertyValueHistory"])
        page_sizes.append(size)
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"history still paging after 10 pages of sizes {page_sizes!r}"

    assert max(page_sizes) <= 2, f"maxResults 2 produced pages holding {page_sizes!r} points"
    for entry, (_, points) in series.items():
        got = [(_seconds(p), p["value"]["doubleValue"]) for p in collected[entry]]
        assert got == points, f"{entry}: pages returned {got!r}, expected {points!r} in ascending order"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
