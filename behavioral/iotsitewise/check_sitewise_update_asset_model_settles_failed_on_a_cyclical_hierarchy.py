"""sitewise-update-asset-model-settles-failed-on-a-cyclical-hierarchy."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-update-asset-model-settles-failed-on-a-cyclical-hierarchy"
#: Every asset model and asset this check creates carries this tag, so a leftover is attributable to it.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-async-validation-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once; a delete that never converges raises.
    """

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
                    raise
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                        "ResourceNotFoundException",
                        "ConflictingOperationException",
                    ):
                        raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset models survived teardown: {live!r}")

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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateAssetModel that adds a hierarchy making a model its own descendant is accepted
    SYNCHRONOUSLY and settles at FAILED with `error.code = VALIDATION_ERROR` naming the cycle, so
    the asynchronous-validation surface is not confined to CreateAssetModel.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-child-"),
        assetModelProperties=[_MEASUREMENT],
    )["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the child model did not reach ACTIVE"

    parent_name = ctx.unique_name("sim2real-scn-sw-parent-")
    parent = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=parent_name,
        assetModelProperties=[
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(parent)
    assert _settle(sw, parent)["state"] == "ACTIVE", "the parent model did not reach ACTIVE"
    described = sw.describe_asset_model(assetModelId=parent)

    # Break exactly one thing: add a hierarchy from the parent back to itself.
    sw.update_asset_model(
        assetModelId=parent,
        assetModelName=parent_name,
        assetModelProperties=described["assetModelProperties"],
        assetModelHierarchies=described["assetModelHierarchies"]
        + [{"name": "Self", "childAssetModelId": parent}],
    )
    status = _settle(sw, parent)
    assert status["state"] == "FAILED", (
        f"a cyclical hierarchy update settled at {status['state']!r}; real AWS settles it at FAILED "
        f"rather than refusing the request"
    )
    assert status["error"]["code"] == "VALIDATION_ERROR", (
        f"the failed update reports {status['error']['code']!r}, real AWS reports VALIDATION_ERROR"
    )
    assert status["error"]["message"] == (
        "A cyclical hierarchy definition exists. Asset models can't contain cyclical "
        "hierarchy references."
    ), (
        f"the failure message is {status['error']['message']!r}; real AWS names the cycle with "
        f"this exact wording"
    )

    # Positive control: the same update WITHOUT the self edge settles back at ACTIVE.
    sw.update_asset_model(
        assetModelId=parent,
        assetModelName=parent_name,
        assetModelProperties=described["assetModelProperties"],
        assetModelHierarchies=described["assetModelHierarchies"],
    )
    repaired = _settle(sw, parent)
    assert repaired["state"] == "ACTIVE", (
        f"the control update, with the cycle removed, settled at {repaired!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
