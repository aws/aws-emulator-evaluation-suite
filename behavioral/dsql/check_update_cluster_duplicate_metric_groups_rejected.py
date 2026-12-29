"""update-cluster-duplicate-metric-groups-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-duplicate-metric-groups-rejected"
GROUP = "cluster-configuration"
SERVICES = ["dsql"]

_STATS = {"metricGroup": "STATEMENT_STATISTICS"}
_DUPLICATE_MESSAGE = (
    "The metric group list contains duplicate metric groups."
    " Specify each metric group only once and try again."
)


def _settle_then_delete(dsql, identifier: str) -> None:
    """Delete once the cluster has left any in-flight update; not-found means already gone."""
    deadline = time.monotonic() + 40.0
    try:
        while dsql.get_cluster(identifier=identifier)["status"] != "ACTIVE":
            if time.monotonic() > deadline:
                break
            time.sleep(2.0)
        dsql.delete_cluster(identifier=identifier)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(ctx, dsql, identifier: str, done, what: str) -> dict:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 90.0))
    while True:
        cluster = dsql.get_cluster(identifier=identifier)
        if done(cluster):
            return cluster
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached; last status {cluster['status']!r}, "
                                 f"metricGroups {cluster.get('metricGroups')!r}")
        time.sleep(2.0)


def _client_error(fn) -> tuple:
    """(code, message) of the refusal; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError(f"the request was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateCluster refuses a metricGroups list naming STATEMENT_STATISTICS twice with a
    ValidationException and leaves the cluster's one metric group as it was; an empty list clears it.

    Reference: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/dsql-statement-statistics.html
    """
    dsql = ctx.client("dsql")
    created = dsql.create_cluster(
        deletionProtectionEnabled=False, metricGroups=[_STATS], tags={"sim2real": CHECK}
    )
    identifier = created["identifier"]
    ctx.on_cleanup(lambda i=identifier: _settle_then_delete(dsql, i))
    assert re.fullmatch(r"[a-z0-9]{26}", identifier), f"identifier shape: {identifier!r}"
    assert created.get("metricGroups") == [_STATS], (
        f"CreateCluster echoed metricGroups {created.get('metricGroups')!r}"
    )

    active = _poll(ctx, dsql, identifier, lambda c: c["status"] == "ACTIVE", "ACTIVE")
    assert active.get("metricGroups") == [_STATS], (
        f"GetCluster metricGroups after create: {active.get('metricGroups')!r}"
    )

    got = _client_error(
        lambda: dsql.update_cluster(identifier=identifier, metricGroups=[_STATS, dict(_STATS)])
    )
    assert got == ("ValidationException", _DUPLICATE_MESSAGE), (
        f"duplicate metric groups answered {got!r}"
    )

    kept = dsql.get_cluster(identifier=identifier)
    assert kept["status"] == "ACTIVE", f"status after the refused update: {kept['status']!r}"
    assert kept.get("metricGroups") == [_STATS], (
        f"metricGroups after the refused update: {kept.get('metricGroups')!r}"
    )

    updated = dsql.update_cluster(identifier=identifier, metricGroups=[])
    assert updated["identifier"] == identifier, f"UpdateCluster answered for {updated['identifier']!r}"
    cleared = _poll(
        ctx, dsql, identifier,
        lambda c: c["status"] == "ACTIVE" and not c.get("metricGroups"),
        "ACTIVE with no metric group",
    )
    assert cleared.get("metricGroups") == [], (
        f"metricGroups after clearing: {cleared.get('metricGroups')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
