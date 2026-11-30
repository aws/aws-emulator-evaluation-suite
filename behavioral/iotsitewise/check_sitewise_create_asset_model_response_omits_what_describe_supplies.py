"""sitewise-create-asset-model-response-omits-what-describe-supplies."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-response-omits-what-describe-supplies"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-config-round-trip"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0

_MEASUREMENT = {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}}


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once, raising if any model is still live when its budget runs out.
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
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if not live:
                return
            time.sleep(5.0)
        raise AssertionError(f"iotsitewise asset model(s) survived teardown: {live!r}")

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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAssetModel's response carries only `assetModelId`, `assetModelArn` and
    `assetModelStatus`; DescribeAssetModel on the same id additionally supplies the name, the
    properties, version, eTag and timestamps that create omits.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    name = ctx.unique_name("sim2real-scn-sw-shape-")
    created = sw.create_asset_model(tags=_TAGS, assetModelName=name, assetModelProperties=[_MEASUREMENT])
    models.append(created["assetModelId"])
    payload = {k: v for k, v in created.items() if k != "ResponseMetadata"}
    assert sorted(payload) == ["assetModelArn", "assetModelId", "assetModelStatus"], (
        f"CreateAssetModel answered with {sorted(payload)!r}; real AWS returns exactly the id, the "
        f"arn and the status"
    )
    assert created["assetModelStatus"]["state"] == "CREATING", (
        f"the create response reports {created['assetModelStatus']['state']!r}, real AWS reports "
        f"CREATING"
    )
    assert _settle(sw, created["assetModelId"])["state"] == "ACTIVE", "the model never went ACTIVE"

    described = sw.describe_asset_model(assetModelId=created["assetModelId"])
    supplied = {k for k in described if k != "ResponseMetadata"} - set(payload)
    for key in ("assetModelName", "assetModelProperties", "assetModelHierarchies",
                "assetModelVersion", "eTag", "assetModelCreationDate",
                "assetModelLastUpdateDate", "assetModelType"):
        assert key in supplied, (
            f"DescribeAssetModel does not supply {key!r} on top of what create returned; it supplies "
            f"{sorted(supplied)!r}"
        )
    assert described["assetModelName"] == name, (
        f"the described name is {described['assetModelName']!r}, created as {name!r}"
    )
    assert described["assetModelArn"] == created["assetModelArn"], (
        "describe and create disagree about the model arn"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
