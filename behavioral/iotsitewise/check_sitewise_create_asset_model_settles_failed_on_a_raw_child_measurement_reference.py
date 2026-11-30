"""sitewise-create-asset-model-settles-failed-on-a-raw-child-measurement-reference."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-settles-failed-on-a-raw-child-measurement-reference"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-async-validation-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _metric(name: str, variables: list[dict]) -> dict:
    return {
        "name": name,
        "dataType": "DOUBLE",
        "type": {
            "metric": {
                "expression": "avg(power)",
                "variables": variables,
                "window": {"tumbling": {"interval": "5m"}},
            }
        },
    }


def _reaper(sw, ids: list[str]):
    """Issue every delete newest-first, THEN wait once: deletion is async and reverse-dependency
    ordered, so a per-model wait-then-delete would serialise and make teardown's clock their sum."""

    def _reap() -> None:
        live: list[str] = []
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    live.append(model_id)
                    continue
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset models survived teardown: {live!r}")

    return _reap


def _settle(sw, model_id: str) -> dict:
    """Poll one asset model to a TERMINAL state and return its status.

    Polls to the state rather than sleeping: `create_asset_model` returns while the model is still
    CREATING, and the terminal state is the only place this check's verdict appears.
    """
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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A parent metric's hierarchy variable pointing at a child's raw MEASUREMENT property is
    accepted with a 200 and `CREATING`, then settles at FAILED with `error.code = VALIDATION_ERROR`;
    the otherwise-identical request pointing at the child's METRIC property reaches ACTIVE instead."""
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
    child_status = _settle(sw, child)
    assert child_status["state"] == "ACTIVE", (
        f"the child model did not reach ACTIVE: {child_status!r}"
    )
    by_name = {
        p["name"]: p["id"]
        for p in sw.describe_asset_model(assetModelId=child)["assetModelProperties"]
    }

    # Break exactly one thing: point the parent's hierarchy variable at the child's raw MEASUREMENT.
    bad_create = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-bad-"),
        assetModelProperties=[
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
            _metric(
                "FleetAverageActivePower",
                [{
                    "name": "power",
                    "value": {"propertyId": by_name["ActivePower"], "hierarchyId": "Turbines"},
                }],
            ),
        ],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )
    models.append(bad_create["assetModelId"])
    assert bad_create["assetModelStatus"]["state"] == "CREATING", (
        f"the illegal model's CreateAssetModel response reported "
        f"{bad_create['assetModelStatus']['state']!r}; real AWS accepts it as CREATING, which is why "
        f"no synchronous response distinguishes it from a legal request"
    )
    bad_status = _settle(sw, bad_create["assetModelId"])
    assert bad_status["state"] == "FAILED", (
        f"a parent metric referencing the child's raw measurement settled at "
        f"{bad_status['state']!r}; real AWS settles it at FAILED"
    )
    assert bad_status["error"]["code"] == "VALIDATION_ERROR", (
        f"the failed model reports error code {bad_status['error']['code']!r}, real AWS reports "
        f"VALIDATION_ERROR"
    )
    assert "non-metric property from a child model" in bad_status["error"]["message"], (
        f"the failure names something other than the child-measurement rule: "
        f"{bad_status['error']['message']!r}"
    )

    # Positive control: the same request with the child's METRIC property reaches ACTIVE.
    good = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-good-"),
        assetModelProperties=[
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
            _metric(
                "FleetAverageActivePower",
                [{
                    "name": "power",
                    "value": {"propertyId": by_name["ActivePowerAvg"], "hierarchyId": "Turbines"},
                }],
            ),
        ],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(good)
    good_status = _settle(sw, good)
    assert good_status["state"] == "ACTIVE", (
        f"the legal metric-of-a-child-metric shape settled at {good_status!r}; it is the control and "
        f"must reach ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
