"""sitewise-update-asset-model-repairs-a-failed-model-to-active."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-update-asset-model-repairs-a-failed-model-to-active"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-failed-state-recovery"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _metric(name: str, variables: list[dict], expression: str = "avg(power)",
            interval: str = "5m") -> dict:
    return {
        "name": name,
        "dataType": "DOUBLE",
        "type": {
            "metric": {
                "expression": expression,
                "variables": variables,
                "window": {"tumbling": {"interval": interval}},
            }
        },
    }


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, retrying newest-first
    until each describes not-found, and raise if one never clears.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum; this issues every
    delete together and waits once per round instead.
    """

    def _reap() -> None:
        remaining = list(reversed(ids))
        last_error: ClientError | None = None
        for _ in range(12):
            still_live: list[str] = []
            for model_id in remaining:
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    last_error = exc
                still_live.append(model_id)
            remaining = still_live
            if not remaining:
                return
            time.sleep(5.0)
        raise AssertionError(
            f"iotsitewise asset model(s) survived teardown: {remaining!r}"
        ) from last_error

    return _reap


def _settle(sw, model_id: str) -> dict:
    """Poll one asset model to a TERMINAL state and return its status."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]
        if last["state"] in ("ACTIVE", "FAILED"):
            return last
        time.sleep(3.0)
    raise AssertionError(
        f"asset model {model_id!r} never left {last!r} within {_SETTLE_DEADLINE_S}s"
    )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model that settled at FAILED is not terminal: UpdateAssetModel is accepted on it and
    settles it at ACTIVE with the error gone, keeping the same model id — the retry path a caller
    depends on after a rejected rollup definition, rather than recreating the model under a new id.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the child model did not reach ACTIVE"
    by_name = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=child)["assetModelProperties"]
    }

    broken_name = ctx.unique_name("sim2real-scn-sw-broken-")
    broken = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=broken_name,
        assetModelProperties=[
            _metric("FleetAverageActivePower",
                    [{"name": "power",
                      "value": {"propertyId": by_name["ActivePower"], "hierarchyId": "Turbines"}}])],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(broken)
    failed = _settle(sw, broken)
    assert failed["state"] == "FAILED", (
        f"the deliberately illegal model settled at {failed['state']!r}; this check needs a FAILED "
        f"model to repair"
    )
    assert failed["error"]["code"] == "VALIDATION_ERROR", (
        f"the failed model reports {failed['error']['code']!r}"
    )

    # Repair: point the same variable at the child's METRIC property instead. The property's
    # server-assigned id is carried through — UpdateAssetModel is a whole-model REPLACE and rejects a
    # property respecified by name alone, even on a model that never reached ACTIVE.
    broken_described = sw.describe_asset_model(assetModelId=broken)
    repaired_property = _metric(
        "FleetAverageActivePower",
        [{"name": "power",
          "value": {"propertyId": by_name["ActivePowerAvg"], "hierarchyId": "Turbines"}}])
    repaired_property["id"] = broken_described["assetModelProperties"][0]["id"]
    sw.update_asset_model(
        assetModelId=broken,
        assetModelName=broken_name,
        assetModelProperties=[repaired_property],
        assetModelHierarchies=broken_described["assetModelHierarchies"],
    )
    repaired = _settle(sw, broken)
    assert repaired["state"] == "ACTIVE", (
        f"UpdateAssetModel on a FAILED model settled at {repaired!r}; real AWS accepts the repair and "
        f"reaches ACTIVE"
    )
    assert "error" not in repaired, (
        f"the repaired model still carries an error: {repaired!r}"
    )
    described = sw.describe_asset_model(assetModelId=broken)
    assert described["assetModelId"] == broken, "the repair changed the model id"
    assert described["assetModelName"] == broken_name, (
        f"the repaired model describes as {described['assetModelName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
