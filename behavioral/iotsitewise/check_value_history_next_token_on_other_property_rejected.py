"""value-history-next-token-on-other-property-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "value-history-next-token-on-other-property-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID_FORM = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call returned {answer!r}")


def _wait_for(look, satisfied, goal: str, cap_s: float = 240.0):
    end = time.monotonic() + cap_s
    while True:
        latest = look()
        if satisfied(latest):
            return latest
        if time.monotonic() > end:
            raise AssertionError(f"{goal} did not hold within {cap_s:.0f}s; latest {latest!r}")
        time.sleep(2)


def _retire_asset(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)

    def vanished():
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(vanished, bool, "asset deletion")


def _tvs(resp) -> list[tuple[int, float]]:
    return [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"])
            for v in resp["assetPropertyValueHistory"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A nextToken issued for one asset property's history is refused when presented for a
    sibling property of the same asset; each property pages through its own tokens.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sib-model-"),
        assetModelProperties=[
            {"name": "InletTemp", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "OutletTemp", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    assert _UUID_FORM.fullmatch(model_id), f"model id {model_id!r} is not UUID-shaped"
    model = _wait_for(lambda: sw.describe_asset_model(assetModelId=model_id),
                      lambda m: m["assetModelStatus"]["state"] == "ACTIVE", "model ACTIVE")
    by_name = {p["name"]: p["id"] for p in model["assetModelProperties"]}
    inlet, outlet = by_name["InletTemp"], by_name["OutletTemp"]
    for label, pid in (("InletTemp", inlet), ("OutletTemp", outlet)):
        assert _UUID_FORM.fullmatch(pid), f"the {label} property id {pid!r} is not UUID-shaped"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-sib-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_teardown(lambda: _retire_asset(sw, asset_id), "ResourceNotFoundException"))
    assert _UUID_FORM.fullmatch(asset_id), f"asset id {asset_id!r} is not UUID-shaped"
    _wait_for(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"],
              lambda st: st["state"] == "ACTIVE", "asset ACTIVE")

    start = int(time.time()) - 1500
    inlet_pts = [(start + 20 * i, 70.0 + i) for i in range(3)]
    outlet_pts = [(start + 20 * i, 90.0 + i) for i in range(3)]
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": eid, "assetId": asset_id, "propertyId": pid,
         "propertyValues": [
             {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
              "quality": "GOOD"}
             for t, v in pts
         ]}
        for eid, pid, pts in (("inlet", inlet, inlet_pts), ("outlet", outlet, outlet_pts))
    ])
    assert put["errorEntries"] == [], f"ingestion refused entries: {put['errorEntries']!r}"

    window = {
        "assetId": asset_id,
        "startDate": datetime.fromtimestamp(start - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(start + 120, tz=timezone.utc),
        "maxResults": 1,
    }
    for pid, pts in ((inlet, inlet_pts), (outlet, outlet_pts)):
        _wait_for(lambda pid=pid: _tvs(sw.get_asset_property_value_history(
                      **dict(window, maxResults=10), propertyId=pid)),
                  lambda seen, pts=pts: seen == pts, "every point readable")

    inlet_head = sw.get_asset_property_value_history(**window, propertyId=inlet)
    inlet_token = inlet_head.get("nextToken")
    assert inlet_token, f"the inlet first page carried no nextToken: {inlet_head!r}"
    outlet_head = sw.get_asset_property_value_history(**window, propertyId=outlet)
    assert _tvs(outlet_head) == [outlet_pts[0]], (
        f"the outlet first page held {_tvs(outlet_head)!r}, expected {[outlet_pts[0]]!r}"
    )

    got = _refused_with(lambda: sw.get_asset_property_value_history(
        **window, propertyId=outlet, nextToken=inlet_token))
    assert got == ("InvalidRequestException",
                   "The provided next token does not match query filtering parameters"), (
        f"the inlet token presented for the outlet property was answered with {got!r}"
    )

    own = sw.get_asset_property_value_history(**window, propertyId=inlet, nextToken=inlet_token)
    assert _tvs(own) == [inlet_pts[1]], (
        f"the inlet token on its own property resumed at {_tvs(own)!r}, "
        f"expected {[inlet_pts[1]]!r}"
    )
    outlet_token = outlet_head.get("nextToken")
    assert outlet_token, f"the outlet first page carried no nextToken: {outlet_head!r}"
    sibling = sw.get_asset_property_value_history(**window, propertyId=outlet,
                                                 nextToken=outlet_token)
    assert _tvs(sibling) == [outlet_pts[1]], (
        f"the outlet's own token resumed at {_tvs(sibling)!r}, expected {[outlet_pts[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
