"""sitewise-unset-asset-model-description-stays-absent."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-unset-asset-model-description-stays-absent"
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
    deletes newest-first and waits once, raising if any model is still live when the budget runs out.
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
                    live.append(model_id)
                    continue
                live.append(model_id)
                try:
                    sw.delete_asset_model(assetModelId=model_id)
                except ClientError:
                    pass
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model created without `assetModelDescription` comes back with that key ABSENT — not
    empty, not null — while `assetModelHierarchies` and `assetModelCompositeModels`, also unset,
    come back as empty LISTS; setting a description then makes the key appear with the value set.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    bare = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-bare-"),
        assetModelProperties=[_MEASUREMENT],
    )["assetModelId"]
    models.append(bare)
    assert _settle(sw, bare)["state"] == "ACTIVE", "the bare model did not reach ACTIVE"
    described = sw.describe_asset_model(assetModelId=bare)
    assert "assetModelDescription" not in described, (
        f"an unset description came back as {described.get('assetModelDescription')!r}; real AWS "
        f"omits the key entirely"
    )
    assert described["assetModelHierarchies"] == [], (
        f"unset hierarchies came back as {described['assetModelHierarchies']!r}; real AWS returns an "
        f"empty list, not an absent key"
    )
    assert described["assetModelCompositeModels"] == [], (
        f"unset composite models came back as {described['assetModelCompositeModels']!r}"
    )

    described_text = "sim2real windfarm rollup probe"
    withdesc = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=ctx.unique_name("sim2real-scn-sw-desc-"),
        assetModelDescription=described_text,
        assetModelProperties=[_MEASUREMENT],
    )["assetModelId"]
    models.append(withdesc)
    assert _settle(sw, withdesc)["state"] == "ACTIVE", "the described model did not reach ACTIVE"
    got = sw.describe_asset_model(assetModelId=withdesc)
    assert got["assetModelDescription"] == described_text, (
        f"a set description came back as {got.get('assetModelDescription')!r}, set to "
        f"{described_text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
