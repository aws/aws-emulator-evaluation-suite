"""sitewise-create-asset-model-rejects-a-duplicate-asset-model-name."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-create-asset-model-rejects-a-duplicate-asset-model-name"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-uniqueness-rejection"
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


def _error(fn) -> tuple[str, str | None]:
    """The AWS error code and message fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _model_names(sw) -> list[str]:
    """Every asset-model name in the account, paginated, since page one alone can miss it."""
    names: list[str] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        names.extend(s["name"] for s in page["assetModelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateAssetModel on a live model name is rejected with
    ResourceAlreadyExistsException, and ListAssetModels still shows exactly one model of that name.

    Only a second call against state the first left behind can grade the account-global name space.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    name = ctx.unique_name("sim2real-scn-sw-dupname-")
    first = sw.create_asset_model(tags=_TAGS, assetModelName=name, assetModelProperties=[_MEASUREMENT])["assetModelId"]
    models.append(first)
    assert _settle(sw, first)["state"] == "ACTIVE", "the control model did not reach ACTIVE"

    code, message = _error(lambda: sw.create_asset_model(
        tags=_TAGS,
        assetModelName=name, assetModelProperties=[_MEASUREMENT]))
    assert code == "ResourceAlreadyExistsException", (
        f"a duplicate CreateAssetModel raised {code!r}; real AWS rejects it with "
        f"ResourceAlreadyExistsException"
    )
    assert message == "Another asset model is already using the same name", (
        f"a duplicate CreateAssetModel raised message {message!r}; real AWS says "
        f"'Another asset model is already using the same name'"
    )

    occurrences = _model_names(sw).count(name)
    assert occurrences == 1, (
        f"ListAssetModels reports {occurrences} models named {name!r} after a rejected duplicate "
        f"create, expected exactly 1"
    )
    assert sw.describe_asset_model(assetModelId=first)["assetModelStatus"]["state"] == "ACTIVE", (
        "the rejected duplicate disturbed the live model"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
