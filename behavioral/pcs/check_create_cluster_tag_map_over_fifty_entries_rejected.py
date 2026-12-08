"""create-cluster-tag-map-over-fifty-entries-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-tag-map-over-fifty-entries-rejected"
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


def _tag_map(prefix: str, count: int) -> dict:
    return {f"{prefix}-{i:03d}": f"v{i}" for i in range(count)}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses an empty tag map, a map of 201 entries and one of 51 entries, creating
    nothing each time, and accepts a map of exactly 50 entries, which ListTagsForResource returns.
    """
    # The service would never see an out-of-range map if the SDK rejected it locally first.
    pcs = ctx.client("pcs", config=Config(parameter_validation=False))
    net = ctx.network()
    subnet_id, sg_id = net.subnet_ids[0], net.security_group_id
    name = ctx.unique_name("sim2real-pcs-tagcap").replace("_", "-")[:40]

    def create(tag_map):
        return pcs.create_cluster(
            clusterName=name,
            scheduler={"type": "SLURM", "version": "25.05"},
            size="SMALL",
            networking={"subnetIds": [subnet_id], "securityGroupIds": [sg_id]},
            tags=tag_map,
        )

    def refused(tag_map):
        try:
            resp = create(tag_map)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        cid = resp["cluster"]["id"]
        ctx.on_cleanup(lambda: _delete_cluster(pcs, cid))
        raise AssertionError(f"CreateCluster with {len(tag_map)} tags was accepted: {resp['cluster']['status']!r}")

    got = refused({})
    assert got == ("ValidationException", "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must have length greater than or equal to 1"), (
        f"an empty tag map gave {got!r}"
    )
    got = refused(_tag_map("sim2real-k", 201))
    assert got == ("ValidationException", "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must have length less than or equal to 200"), (
        f"a 201-entry tag map gave {got!r}"
    )
    got = refused(_tag_map("sim2real-k", 51))
    assert got == ("ServiceQuotaExceededException", "The resultant tag set must not have more than 50 user tags."), (
        f"a 51-entry tag map gave {got!r}"
    )

    listed = [c["name"] for page in pcs.get_paginator("list_clusters").paginate() for c in page["clusters"]]
    assert name not in listed, f"a refused CreateCluster left a cluster named {name!r}"

    fifty = _tag_map("sim2real-k", 50)
    created = create(fifty)["cluster"]
    cluster_id, cluster_arn = created["id"], created["arn"]
    ctx.on_cleanup(lambda: _delete_cluster(pcs, cluster_id))
    assert cluster_id.startswith("pcs_"), f"cluster id {cluster_id!r} is not a pcs_ id"
    assert created["name"] == name, f"created cluster is named {created['name']!r}, expected {name!r}"
    assert created["status"] in ("CREATING", "ACTIVE"), f"new cluster status {created['status']!r}"

    cluster = _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        _budget(ctx, 1500.0),
        "cluster ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}: {cluster.get('errorInfo')!r}"

    stored = pcs.list_tags_for_resource(resourceArn=cluster_arn)["tags"]
    assert stored == fifty, (
        f"ListTagsForResource returned {len(stored)} tags; missing {sorted(set(fifty) - set(stored))[:5]!r}, "
        f"extra {sorted(set(stored) - set(fifty))[:5]!r}"
    )

    pcs.delete_cluster(clusterIdentifier=cluster_id)
    _poll(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, _budget(ctx, 1200.0), "cluster deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
