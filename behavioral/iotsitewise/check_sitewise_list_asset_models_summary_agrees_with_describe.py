"""sitewise-list-asset-models-summary-agrees-with-describe."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-list-asset-models-summary-agrees-with-describe"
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


def _reaper(sw, ids: list[str]):
    """A single net over every model this check creates: issue every delete, THEN wait once.

    Asset-model deletion is asynchronous AND reverse-dependency ordered, so a per-create net would
    serialise a delete-and-wait per model and make teardown's clock the sum. This issues all the
    deletes newest-first and waits once; only a not-found code is swallowed, every other failure
    raises.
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
    """Every asset-model summary in the account, paginated.

    The account is shared with other concurrent runs, so page one is not guaranteed to hold this
    model: a membership assertion must walk every page rather than assume page one.
    """
    out: list[dict] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        out.extend(page["assetModelSummaries"])
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListAssetModels summary carries exactly `arn, assetModelType, creationDate, id,
    lastUpdateDate, name, status, version` — a strict SUBSET of DescribeAssetModel, with no
    properties or hierarchies — and every shared field agrees between the two reads."""
    sw = ctx.client("iotsitewise")
    models: list[str] = []
    ctx.on_cleanup(_reaper(sw, models))  # BEFORE the first create

    name = ctx.unique_name("sim2real-scn-sw-summary-")
    model_id = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=name,
        assetModelProperties=[
            _MEASUREMENT,
            _metric("ActivePowerAvg", [{"name": "power", "value": {"propertyId": "ActivePower"}}]),
        ],
    )["assetModelId"]
    models.append(model_id)
    assert _settle(sw, model_id)["state"] == "ACTIVE", "the model did not reach ACTIVE"

    matching = [s for s in _summaries(sw) if s["id"] == model_id]
    assert len(matching) == 1, (
        f"ListAssetModels reports {len(matching)} summaries for {model_id!r}, expected exactly 1"
    )
    summary = matching[0]
    assert sorted(summary) == ["arn", "assetModelType", "creationDate", "id", "lastUpdateDate",
                               "name", "status", "version"], (
        f"the summary carries {sorted(summary)!r}; real AWS reports exactly the eight scalar fields "
        f"and neither properties nor hierarchies"
    )

    described = sw.describe_asset_model(assetModelId=model_id)
    assert summary["name"] == described["assetModelName"] == name, (
        f"the summary name {summary['name']!r} and the describe name "
        f"{described['assetModelName']!r} disagree"
    )
    assert summary["arn"] == described["assetModelArn"], (
        f"the summary arn {summary['arn']!r} and the describe arn "
        f"{described['assetModelArn']!r} disagree"
    )
    assert summary["status"]["state"] == described["assetModelStatus"]["state"] == "ACTIVE", (
        f"the summary state {summary['status']['state']!r} and the describe state "
        f"{described['assetModelStatus']['state']!r} disagree"
    )
    assert summary["creationDate"] == described["assetModelCreationDate"], (
        f"the summary creationDate {summary['creationDate']!r} and the describe "
        f"{described['assetModelCreationDate']!r} disagree"
    )
    assert summary["assetModelType"] == described["assetModelType"] == "ASSET_MODEL", (
        f"the summary type is {summary['assetModelType']!r} and the describe type is "
        f"{described['assetModelType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
