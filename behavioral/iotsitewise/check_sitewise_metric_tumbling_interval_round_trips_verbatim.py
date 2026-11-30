"""sitewise-metric-tumbling-interval-round-trips-verbatim."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-metric-tumbling-interval-round-trips-verbatim"
#: Every asset model and asset this check creates carries this tag.
_TAGS = {"sim2real": CHECK}
GROUP = "asset-model-config-round-trip"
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


#: ConflictingOperationException is the expected shape of "still deleting another dependent
#: model" mid-sweep; any other code on a delete is a real failure and must raise.
_DELETE_RETRYABLE = {"ResourceNotFoundException", "ConflictingOperationException"}


def _reaper(sw, ids: list[str]):
    """Deletes every model newest-first, then waits once: asset-model deletion is async and
    reverse-dependency ordered, so a per-model delete-and-wait would sum each model's wait
    instead of overlapping them.
    """

    def _reap() -> None:
        live: list[str] = list(ids)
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
                    if exc.response["Error"]["Code"] not in _DELETE_RETRYABLE:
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tumbling interval submitted as `5m` comes back verbatim as `5m`, and one submitted as
    `PT5M` comes back verbatim as `PT5M`, compared against each other in the same run: SiteWise
    stores the spelling it was given and normalises neither into the other.
    """
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    observed = {}
    for spelling in ("5m", "PT5M"):
        model_id = sw.create_asset_model(
            tags=_TAGS,
            assetModelName=ctx.unique_name("sim2real-scn-sw-win-"),
            assetModelProperties=[
                _MEASUREMENT,
                _metric("ActivePowerAvg",
                        [{"name": "power", "value": {"propertyId": "ActivePower"}}],
                        interval=spelling),
            ],
        )["assetModelId"]
        models.append(model_id)
        assert _settle(sw, model_id)["state"] == "ACTIVE", (
            f"the model with interval {spelling!r} did not reach ACTIVE"
        )
        metric_prop = next(
            p for p in sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
            if p["name"] == "ActivePowerAvg"
        )
        observed[spelling] = metric_prop["type"]["metric"]["window"]["tumbling"]["interval"]

    assert observed["5m"] == "5m", (
        f"an interval submitted as '5m' came back as {observed['5m']!r}; real AWS echoes the "
        f"spelling verbatim"
    )
    assert observed["PT5M"] == "PT5M", (
        f"an interval submitted as 'PT5M' came back as {observed['PT5M']!r}; real AWS echoes the "
        f"spelling verbatim"
    )
    assert observed["5m"] != observed["PT5M"], (
        f"both spellings came back as {observed['5m']!r} — SiteWise normalised them, which an "
        f"accept-either hedge would have hidden"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
