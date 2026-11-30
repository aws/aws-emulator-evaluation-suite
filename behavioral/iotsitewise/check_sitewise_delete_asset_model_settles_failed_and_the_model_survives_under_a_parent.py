"""sitewise-delete-asset-model-settles-failed-and-the-model-survives-under-a-parent."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-delete-asset-model-settles-failed-and-the-model-survives-under-a-parent"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-async-delete-rejection"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once; a delete that fails for any reason other than the model
    already being gone raises.
    """

    def _reap() -> None:
        live: list[str] = []
        for _ in range(12):
            live = []
            for model_id in reversed(ids):
                try:
                    described = sw.describe_asset_model(assetModelId=model_id)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                live.append(model_id)
                if described["assetModelStatus"]["state"] == "DELETING":
                    continue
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


def _summaries(sw) -> list[dict]:
    """Every asset-model summary in the account, paginated so a model pushed off the first page
    by others in the account is not missed."""
    out: list[dict] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        out.extend(page["assetModelSummaries"])
    return out


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAssetModel on a child a parent hierarchy still references is ACCEPTED — the
    response reports `DELETING` — and then settles at FAILED with `error.code = VALIDATION_ERROR`
    while the model SURVIVES and is still describable and still listed.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_DeleteAssetModel.html
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    child_name = ctx.unique_name("sim2real-scn-sw-child-")
    child = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=child_name, assetModelProperties=[_MEASUREMENT])["assetModelId"]
    models.append(child)
    assert _settle(sw, child)["state"] == "ACTIVE", "the child model did not reach ACTIVE"

    parent = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-parent-"),
        assetModelProperties=[
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        assetModelHierarchies=[{"name": "Turbines", "childAssetModelId": child}],
    )["assetModelId"]
    models.append(parent)
    assert _settle(sw, parent)["state"] == "ACTIVE", "the parent model did not reach ACTIVE"

    # Break exactly one thing: delete the child in the WRONG order, parent still referencing it.
    accepted = sw.delete_asset_model(assetModelId=child)
    assert accepted["assetModelStatus"]["state"] == "DELETING", (
        f"DeleteAssetModel on a referenced child answered "
        f"{accepted['assetModelStatus']['state']!r}; real AWS accepts it and reports DELETING, which "
        f"is why no synchronous response distinguishes it from a legal delete"
    )
    status = _settle(sw, child)
    assert status["state"] == "FAILED", (
        f"the referenced child settled at {status['state']!r} after an accepted delete; real AWS "
        f"settles it at FAILED"
    )
    assert status["error"]["code"] == "VALIDATION_ERROR", (
        f"the failed delete reports {status['error']['code']!r}, real AWS reports VALIDATION_ERROR"
    )
    assert status["error"]["message"] == (
        "Attempted to delete an asset model that is referenced by a hierarchy in a parent asset "
        "model. You must remove hierarchy references before you can delete the asset model."
    ), f"the failed delete's message is {status['error']['message']!r}"
    # The effect that must be ABSENT is the deletion.
    assert child_name in [s["name"] for s in _summaries(sw)], (
        f"the child {child_name!r} is gone from ListAssetModels after a delete real AWS refused"
    )
    surviving = sw.describe_asset_model(assetModelId=child)
    assert surviving["assetModelName"] == child_name, (
        f"the surviving child describes as {surviving['assetModelName']!r}"
    )

    # Positive control: remove the reference, and the same delete now converges.
    parent_described = sw.describe_asset_model(assetModelId=parent)
    sw.update_asset_model(
        assetModelId=parent,
        assetModelName=parent_described["assetModelName"],
        assetModelProperties=parent_described["assetModelProperties"],
        assetModelHierarchies=[],
    )
    assert _settle(sw, parent)["state"] == "ACTIVE", "dropping the hierarchy did not settle ACTIVE"
    sw.delete_asset_model(assetModelId=child)
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    gone = False
    while time.monotonic() < deadline:
        try:
            sw.describe_asset_model(assetModelId=child)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                gone = True
                break
            raise
        time.sleep(3.0)
    assert gone, (
        f"with the hierarchy reference removed, the child {child!r} still did not delete within "
        f"{_SETTLE_DEADLINE_S}s — the control never converged, so the negative above proves nothing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
