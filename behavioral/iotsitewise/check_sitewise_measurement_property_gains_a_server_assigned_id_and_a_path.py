"""sitewise-measurement-property-gains-a-server-assigned-id-and-a-path."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-measurement-property-gains-a-server-assigned-id-and-a-path"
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
    """A property submitted with a name and no id comes back carrying a server-assigned uuid
    `id` and a `path` of `{id, name}` steps naming the model then the property, matched here
    against the model's own id and name read at run time rather than frozen constants.
    """
    import uuid as _uuid

    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    name = ctx.unique_name("sim2real-scn-sw-ids-")
    model_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=name,
        assetModelProperties=[
            _MEASUREMENT,
            {"name": "TotalActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
    )["assetModelId"]
    models.append(model_id)
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the model did not reach ACTIVE"

    props = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    assert [p["name"] for p in props] == ["ActivePower", "TotalActivePower"], (
        f"the property list came back as {[p['name'] for p in props]!r}, submitted in the order "
        f"['ActivePower', 'TotalActivePower']"
    )
    ids = set()
    for prop in props:
        parsed = _uuid.UUID(prop["id"])
        assert str(parsed) == prop["id"], f"property id {prop['id']!r} is not a canonical uuid"
        ids.add(prop["id"])
        assert [step["name"] for step in prop["path"]] == [name, prop["name"]], (
            f"the path for {prop['name']!r} is {[s['name'] for s in prop['path']]!r}; real AWS "
            f"reports the model name then the property name"
        )
        assert prop["path"][0]["id"] == model_id, (
            f"the path's first step points at {prop['path'][0]['id']!r}, not at the model "
            f"{model_id!r}"
        )
        assert prop["path"][1]["id"] == prop["id"], (
            f"the path's last step is {prop['path'][1]['id']!r}, not the property's own id "
            f"{prop['id']!r}"
        )
    assert len(ids) == 2, f"the two properties share an id: {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
