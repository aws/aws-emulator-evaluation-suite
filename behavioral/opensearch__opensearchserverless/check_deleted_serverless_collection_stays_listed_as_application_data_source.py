"""deleted-serverless-collection-stays-listed-as-application-data-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-serverless-collection-stays-listed-as-application-data-source"
GROUP = "cross-service"
SERVICES = ["opensearch", "opensearchserverless"]

_ADMIN_USERS = "opensearchDashboards.dashboardAdmin.users"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    return max(30.0, min(cap, left - 120.0))


def _await_active_collection(aoss, coll_id: str, budget_s: float) -> dict:
    """BatchGetCollection by id until the collection reads ACTIVE; FAILED or the deadline raises."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        found = aoss.batch_get_collection(ids=[coll_id])["collectionDetails"]
        status = found[0]["status"] if found else None
        if status == "ACTIVE":
            return found[0]
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"collection reached {status!r}, not ACTIVE, within {budget_s:.0f}s")
        # poll-interval: backs off from 2 s while the collection provisions
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _remove_collection(aoss, coll_id: str, budget_s: float) -> None:
    """Delete the collection unless already deleting, then wait until it is no longer listed."""
    found = aoss.batch_get_collection(ids=[coll_id])["collectionDetails"]
    if found and found[0]["status"] != "DELETING":
        try:
            aoss.delete_collection(id=coll_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    deadline = time.monotonic() + budget_s
    while aoss.batch_get_collection(ids=[coll_id])["collectionDetails"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"collection still listed {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _remove_application(osc, app_id: str, budget_s: float) -> None:
    """Delete the application and wait until GetApplication answers not-found."""
    try:
        osc.delete_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            osc.get_application(id=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application still readable {budget_s:.0f}s after its delete")
        # poll-interval: backs off from 2 s so concurrent deletes stay under the read rate
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _await_application(osc, app_id: str, budget_s: float) -> dict:
    """GetApplication until the status reads ACTIVE; FAILED or the deadline raises."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        app = osc.get_application(id=app_id)
        if app.get("status") == "ACTIVE":
            return app
        if app.get("status") == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"application status {app.get('status')!r}, not ACTIVE")
        # poll-interval: backs off from 2 s so concurrent polls stay under the read rate
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a serverless collection an OpenSearch UI application uses is not blocked by the
    application, and the application stays ACTIVE still listing the deleted collection's ARN.
    """
    aoss = ctx.client("opensearchserverless")
    osc = ctx.client("opensearch")

    coll_name = ctx.unique_name("sim2real-xsvc-")
    policy_name = ctx.unique_name("sim2real-xsvc-")
    aoss.create_security_policy(
        name=policy_name,
        type="encryption",
        policy=json.dumps({
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}],
            "AWSOwnedKey": True,
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda n=policy_name: aoss.delete_security_policy(name=n, type="encryption"),
        "ResourceNotFoundException",
    ))
    created = aoss.create_collection(
        name=coll_name, type="SEARCH", standbyReplicas="DISABLED",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["createCollectionDetail"]
    coll_id = created["id"]
    ctx.on_cleanup(lambda i=coll_id: _remove_collection(aoss, i, _budget(ctx, 300.0)))
    assert re.fullmatch(r"[a-z0-9]{3,40}", coll_id), f"collection id of unexpected shape: {coll_id!r}"
    coll_arn = _await_active_collection(aoss, coll_id, _budget(ctx, 900.0))["arn"]
    assert coll_arn == (
        f"arn:{coll_arn.split(':')[1]}:aoss:{ctx.region}:{ctx.account}:collection/{coll_id}"
    ), f"BatchGetCollection reported an ARN of unexpected shape: {coll_arn!r}"

    app = osc.create_application(
        name=ctx.unique_name("sim2real-xsvc-"),
        dataSources=[{"dataSourceArn": coll_arn}],
        tagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    app_id = app["id"]
    ctx.on_cleanup(lambda i=app_id: _remove_application(osc, i, _budget(ctx, 240.0)))
    assert re.fullmatch(r"[a-z0-9]{3,30}", app_id), f"application id of unexpected shape: {app_id!r}"
    before = _await_application(osc, app_id, _budget(ctx, 300.0))
    sources = [d.get("dataSourceArn") for d in before.get("dataSources") or []]
    assert sources == [coll_arn], f"the new application lists data sources {sources!r}"

    # The delete is accepted while the application still names the collection.
    aoss.delete_collection(id=coll_id)
    _remove_collection(aoss, coll_id, _budget(ctx, 300.0))

    after = osc.get_application(id=app_id)
    kept = [d.get("dataSourceArn") for d in after.get("dataSources") or []]
    assert after.get("status") == "ACTIVE", f"the application moved to {after.get('status')!r}"
    assert kept == [coll_arn], (
        f"after the collection was deleted the application lists data sources {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
