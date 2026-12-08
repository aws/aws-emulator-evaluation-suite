"""list-clusters-summary-agrees-with-get-cluster."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-clusters-summary-agrees-with-get-cluster"
GROUP = "consistency"
SERVICES = ["pcs"]

_SUMMARY_FIELDS = ("arn", "createdAt", "id", "modifiedAt", "name", "status")
_FAILED = ("CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED", "SUSPENDED")
_IN_PROGRESS = ("CREATING", "UPDATING")
_NOT_FOUND = ("ResourceNotFoundException", "AWS PCS couldn't find the cluster you specified.")


def _seconds_left(ctx, fallback: float = 1500.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done`` holds, backing off from 2 s; raise naming the last read on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster_or_none(pcs, cluster_id: str):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_active(cluster: dict) -> bool:
    """Poll predicate: True at ACTIVE; a failure status raises at once instead of being waited out."""
    if cluster["status"] in _FAILED:
        raise AssertionError(f"cluster reached {cluster['status']!r}: {cluster.get('errorInfo')!r}")
    return cluster["status"] == "ACTIVE"


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_cluster(pcs, cluster_id: str) -> None:
    """Delete the cluster once no operation is in progress on it and wait until a read no longer finds it."""
    current = _wait_for(
        lambda: _cluster_or_none(pcs, cluster_id),
        lambda c: c is None or c["status"] not in _IN_PROGRESS,
        "the cluster leaving CREATING or UPDATING before its delete",
        900.0,
    )
    if current is None:
        return
    if current["status"] != "DELETING":
        try:
            pcs.delete_cluster(clusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, "the cluster delete", budget_s=600.0)


def _summaries(pcs) -> dict:
    found = {}
    for page in pcs.get_paginator("list_clusters").paginate():
        for item in page["clusters"]:
            found[item["id"]] = item
    return found


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListClusters item and GetCluster agree on arn, createdAt, id, modifiedAt, name and status
    for the same ACTIVE cluster; once it is deleted, GetCluster and DeleteCluster answer
    ResourceNotFoundException for its id and the item leaves the listing.
    """
    pcs = ctx.client("pcs")
    net = ctx.network()
    name = ctx.unique_name("sim2real-lc-")

    created = pcs.create_cluster(
        clusterName=name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [net.subnet_ids[0]], "securityGroupIds": [net.security_group_id]},
        tags={"sim2real": CHECK},
    )["cluster"]
    cluster_id = created["id"]
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(pcs, cid))
    assert re.fullmatch(r"pcs_[a-zA-Z0-9]+", cluster_id), f"cluster id has an unexpected shape: {cluster_id!r}"
    arn_shape = rf"arn:aws[a-z-]*:pcs:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_id)}"
    assert re.fullmatch(arn_shape, created["arn"]), f"cluster ARN has an unexpected shape: {created['arn']!r}"
    assert created["name"] == name, f"create echoed name {created['name']!r}, sent {name!r}"

    budget = max(_seconds_left(ctx) - 900.0, 300.0)
    got = _wait_for(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        _until_active,
        "the cluster reaching ACTIVE",
        budget,
    )

    item = _wait_for(
        lambda: _summaries(pcs).get(cluster_id),
        lambda s: s is not None and s["status"] == "ACTIVE" and s["modifiedAt"] == got["modifiedAt"],
        "the ListClusters item converging on the ACTIVE cluster",
        120.0,
    )
    for field in _SUMMARY_FIELDS:
        assert item[field] == got[field], (
            f"ListClusters {field}={item[field]!r} but GetCluster {field}={got[field]!r}"
        )

    by_name = pcs.get_cluster(clusterIdentifier=name)["cluster"]
    for field in _SUMMARY_FIELDS:
        assert by_name[field] == item[field], (
            f"GetCluster by name {field}={by_name[field]!r} but ListClusters {field}={item[field]!r}"
        )

    _drop_cluster(pcs, cluster_id)
    got_get = _refusal(lambda: pcs.get_cluster(clusterIdentifier=cluster_id))
    assert got_get == _NOT_FOUND, f"GetCluster on the deleted cluster: {got_get!r}"
    got_delete = _refusal(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id))
    assert got_delete == _NOT_FOUND, f"DeleteCluster on the deleted cluster: {got_delete!r}"
    remaining = _wait_for(
        lambda: _summaries(pcs).get(cluster_id),
        lambda s: s is None,
        "the deleted cluster leaving ListClusters",
        120.0,
    )
    assert remaining is None, f"ListClusters still lists the deleted cluster: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
