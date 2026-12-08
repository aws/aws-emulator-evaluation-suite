"""list-compute-node-groups-max-results-out-of-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-compute-node-groups-max-results-out-of-range-rejected"
GROUP = "validation"
SERVICES = ["pcs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_cluster(pcs, cluster_id) -> None:
    """Delete once the cluster leaves CREATING, since PCS refuses to delete a cluster still creating."""
    deadline = time.monotonic() + 900.0
    while True:
        cluster = _cluster_or_none(pcs, cluster_id)
        if cluster is None:
            return
        if cluster["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    _teardown(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListComputeNodeGroups on an ACTIVE cluster answers a page at maxResults 1 and 100, and
    refuses 0 and 101 with ValidationException naming the bound each one breaks.
    """
    # The SDK would reject maxResults 0 locally, so the request would never reach the service.
    pcs = ctx.client("pcs", config=Config(parameter_validation=False))
    net = ctx.network()
    name = ctx.unique_name("sim2real-pcs-lcngmax").replace("_", "-")[:40]
    created = pcs.create_cluster(
        clusterName=name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [net.subnet_ids[0]], "securityGroupIds": [net.security_group_id]},
        tags={"sim2real": CHECK},
    )["cluster"]
    cluster_id = created["id"]
    ctx.on_cleanup(lambda: _delete_cluster(pcs, cluster_id))
    assert cluster_id.startswith("pcs_"), f"cluster id {cluster_id!r} is not a pcs_ id"

    cluster = _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        _budget(ctx, 1500.0),
        "cluster ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}: {cluster.get('errorInfo')!r}"

    for size in (1, 100):
        page = pcs.list_compute_node_groups(clusterIdentifier=cluster_id, maxResults=size)
        assert page["computeNodeGroups"] == [], f"maxResults={size} listed {page['computeNodeGroups']!r}"
        assert "nextToken" not in page, f"maxResults={size} on an empty cluster returned a nextToken"

    def refused(size):
        try:
            resp = pcs.list_compute_node_groups(clusterIdentifier=cluster_id, maxResults=size)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        raise AssertionError(f"maxResults={size} was accepted: {resp['computeNodeGroups']!r}")

    got = refused(0)
    assert got == ("ValidationException", "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1"), (
        f"maxResults=0 gave {got!r}"
    )
    got = refused(101)
    assert got == ("ValidationException", "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 100"), (
        f"maxResults=101 gave {got!r}"
    )

    pcs.delete_cluster(clusterIdentifier=cluster_id)
    _poll(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, _budget(ctx, 1200.0), "cluster deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
