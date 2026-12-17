"""application-update-data-sources-replaces-the-list."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "application-update-data-sources-replaces-the-list"
GROUP = "configuration-replacement"
SERVICES = ["opensearch"]

def _sources(app: dict) -> list:
    return sorted(
        (d.get("dataSourceArn"), d.get("dataSourceDescription"))
        for d in app.get("dataSources") or []
    )


def _app_sources(osc, app_id: str, want: list, budget_s: float) -> dict:
    """GetApplication until it is ACTIVE with exactly the data sources ``want``."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        app = osc.get_application(id=app_id)
        seen = (app.get("status"), _sources(app))
        if seen == ("ACTIVE", want):
            return app
        if seen[0] == "FAILED":
            raise AssertionError(f"application went FAILED while settling to {want!r}: {seen!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"expected ACTIVE with data sources {want!r}, last read {seen!r}")
        time.sleep(2)


def _drop_application(osc, app_id: str) -> None:
    try:
        osc.delete_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _collections_ready(aoss, names: list, budget_s: float) -> list:
    """BatchGetCollection until every named collection is ACTIVE; returns their ARNs in order."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        found = {c["name"]: c for c in aoss.batch_get_collection(names=names)["collectionDetails"]}
        seen = {n: found.get(n, {}).get("status") for n in names}
        if all(v == "ACTIVE" for v in seen.values()):
            return [found[n]["arn"] for n in names]
        if "FAILED" in seen.values() or time.monotonic() > deadline:
            raise AssertionError(f"collections not ACTIVE within {budget_s:.0f}s: {seen!r}")
        # poll-interval: backs off from 2 s while a collection provisions
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_collection(aoss, name: str) -> None:
    found = aoss.batch_get_collection(names=[name])["collectionDetails"]
    if not found:
        return
    try:
        aoss.delete_collection(id=found[0]["id"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_encryption_policy(ctx, aoss, policy: str, names: list) -> None:
    """Delete the encryption policy once no collection it covers is left."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 600.0) - 30.0)
    while aoss.batch_get_collection(names=names)["collectionDetails"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"collections still present; encryption policy {policy} kept")
        time.sleep(2)
    try:
        aoss.delete_security_policy(name=policy, type="encryption")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApplication's dataSources replaces the associated list: an update naming one of two
    associated collections leaves only that entry, and an empty list removes every association.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/application-data-sources-and-vpc.html
    """
    osc = ctx.client("opensearch")
    aoss = ctx.client("opensearchserverless")
    names = [ctx.unique_name("sim2real-"), ctx.unique_name("sim2real-")]
    policy = ctx.unique_name("sim2real-")
    aoss.create_security_policy(
        name=policy,
        type="encryption",
        policy=json.dumps({
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{n}" for n in names]}],
            "AWSOwnedKey": True,
        }),
    )
    ctx.on_cleanup(lambda: _drop_encryption_policy(ctx, aoss, policy, names))
    for name in names:
        aoss.create_collection(
            name=name,
            type="SEARCH",
            standbyReplicas="DISABLED",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(lambda name=name: _drop_collection(aoss, name))

    app_id = osc.create_application(
        name=ctx.unique_name("sim2real-"), tagList=[{"Key": "sim2real", "Value": CHECK}]
    )["id"]
    ctx.on_cleanup(lambda: _drop_application(osc, app_id))
    budget_s = min(120.0, (ctx.time_left() or 480.0) / 4)
    _app_sources(osc, app_id, [], budget_s)

    kept_arn, dropped_arn = _collections_ready(aoss, names, min(420.0, ctx.time_left() or 420.0))

    osc.update_application(id=app_id, dataSources=[
        {"dataSourceArn": kept_arn, "dataSourceDescription": "first"},
        {"dataSourceArn": dropped_arn, "dataSourceDescription": "first"},
    ])
    _app_sources(osc, app_id, sorted([(kept_arn, "first"), (dropped_arn, "first")]), budget_s)

    # One of the two collections, described anew: an append or a per-ARN merge keeps the other.
    osc.update_application(
        id=app_id, dataSources=[{"dataSourceArn": kept_arn, "dataSourceDescription": "second"}]
    )
    _app_sources(osc, app_id, [(kept_arn, "second")], budget_s)

    osc.update_application(id=app_id, dataSources=[])
    emptied = _app_sources(osc, app_id, [], budget_s)
    assert not emptied.get("dataSources"), (
        f"an empty dataSources update left associations: {emptied.get('dataSources')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
