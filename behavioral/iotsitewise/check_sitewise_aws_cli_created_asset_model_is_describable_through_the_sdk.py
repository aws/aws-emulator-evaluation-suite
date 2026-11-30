"""sitewise-aws-cli-created-asset-model-is-describable-through-the-sdk."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "sitewise-aws-cli-created-asset-model-is-describable-through-the-sdk"
GROUP = "asset-model-cli-sdk-round-trip"
SERVICES = ["iotsitewise"]

#: Every asset-model transition measured in this account settled in 6.2 s. 180 s is the tail
#: allowance, and it is deliberately BELOW 300 so this suite does not lift its own wrapper to 1800 s.
_SETTLE_DEADLINE_S = 180.0


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once.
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
    """A model created through the `aws iotsitewise create-asset-model` CLI, JSON argument and
    all, is describable through the SDK with the property NAME resolved to the same id, and the
    CLI's own `describe-asset-model --query` returns that same id the SDK reports.
    """
    import json
    import shutil
    import subprocess

    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    require_tools("aws")
    aws = shutil.which("aws")

    name = ctx.unique_name("sim2real-scn-sw-cli-")
    properties = json.dumps([
        {"name": "ActivePower", "dataType": "DOUBLE", "type": {"measurement": {}}},
        {"name": "ActivePowerAvg", "dataType": "DOUBLE", "type": {"metric": {
            "expression": "avg(ap)",
            "variables": [{"name": "ap", "value": {"propertyId": "ActivePower"}}],
            "window": {"tumbling": {"interval": "5m"}}}}},
    ])
    # env=ctx.subprocess_env() mirrors the runner's credentials into the CLI and strips AWS_PROFILE;
    # a bare subprocess would resolve the ambient chain and run against the management account.
    created = subprocess.run(
        [aws, "iotsitewise", "create-asset-model", "--region", ctx.region,
         "--asset-model-name", name, "--asset-model-properties", properties,
         "--tags", json.dumps({"sim2real": CHECK}),
         "--query", "assetModelId", "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert created.returncode == 0, f"aws create-asset-model failed: {created.stderr[-400:]}"
    model_id = created.stdout.strip()
    models.append(model_id)
    assert model_id != "", (
        f"the CLI returned no assetModelId; stdout was {created.stdout!r}"
    )

    assert _settle(sw, model_id)["state"] == "ACTIVE", (
        "the CLI-created model did not reach ACTIVE"
    )
    described = sw.describe_asset_model(assetModelId=model_id)
    assert described["assetModelName"] == name, (
        f"the SDK describes the CLI-created model as {described['assetModelName']!r}, created as "
        f"{name!r}"
    )
    by_name = {p["name"]: p["id"] for p in described["assetModelProperties"]}
    metric_prop = next(
        p for p in described["assetModelProperties"] if p["name"] == "ActivePowerAvg")
    assert metric_prop["type"]["metric"]["variables"][0]["value"]["propertyId"] ==         by_name["ActivePower"], (
        f"the CLI's property-name reference resolved to "
        f"{metric_prop['type']['metric']['variables'][0]['value']['propertyId']!r}, not to the "
        f"measurement id {by_name['ActivePower']!r} the SDK reports"
    )

    queried = subprocess.run(
        [aws, "iotsitewise", "describe-asset-model", "--region", ctx.region,
         "--asset-model-id", model_id,
         "--query", "assetModelProperties[?name=='ActivePowerAvg'].id | [0]",
         "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert queried.returncode == 0, f"aws describe-asset-model failed: {queried.stderr[-400:]}"
    assert queried.stdout.strip() == by_name["ActivePowerAvg"], (
        f"the CLI's --query returned {queried.stdout.strip()!r} for the metric property id, the SDK "
        f"reports {by_name['ActivePowerAvg']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
