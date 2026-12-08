"""create-cluster-same-token-replay-of-active-cluster-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-same-token-replay-of-active-cluster-rejected"
GROUP = "idempotency"
SERVICES = ["pcs"]

_CREATE_BUDGET_S = 1500.0
_DELETE_BUDGET_S = 900.0
_ID_RE = re.compile(r"^pcs_[a-z0-9]+$")
_GONE = "AWS PCS couldn't find the cluster you specified."
_NAME_TAKEN = "A cluster with the name you specified already exists."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _status(pcs, cluster_id: str) -> str | None:
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_status(pcs, cluster_id: str, done, budget_s: float) -> str | None:
    """Poll the cluster's status until ``done(status)``; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = _status(pcs, cluster_id)
        if done(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster status still {status!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _own_named(pcs, name: str) -> list[str]:
    ids = []
    for page in pcs.get_paginator("list_clusters").paginate():
        ids += [c["id"] for c in page["clusters"] if c["name"] == name]
    return ids


def _remove_cluster(ctx, pcs, cluster_id: str) -> None:
    """Delete the cluster once it leaves a transitional state, then wait until it is gone."""
    status = _wait_status(
        pcs, cluster_id, lambda s: s not in ("CREATING", "UPDATING"), _budget(ctx, _CREATE_BUDGET_S)
    )
    if status not in (None, "DELETING"):
        try:
            pcs.delete_cluster(clusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_status(pcs, cluster_id, lambda s: s is None, _budget(ctx, _DELETE_BUDGET_S))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Same-token CreateCluster on an ACTIVE cluster is refused (name taken), leaving it unchanged; while
    it deletes, DeleteCluster with its first token or a new one returns an empty result; once gone it is
    not found and a further delete is refused."""
    pcs = ctx.client("pcs")
    net = ctx.network()
    name = ctx.unique_name("sim2real-idem").replace("_", "-")[:40]
    params = {
        "clusterName": name,
        "scheduler": {"type": "SLURM", "version": "25.05"},
        "size": "SMALL",
        "networking": {"subnetIds": [net.subnet_ids[0]], "securityGroupIds": [net.security_group_id]},
        "tags": {"sim2real": CHECK},
    }
    create_token = str(uuid.uuid4())

    first = pcs.create_cluster(clientToken=create_token, **params)["cluster"]
    cluster_id = first["id"]
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(ctx, pcs, cid))
    assert _ID_RE.match(cluster_id), f"cluster id {cluster_id!r} is not shaped pcs_<id>"
    arn_re = rf"^arn:aws[a-z-]*:pcs:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_id)}$"
    assert re.match(arn_re, first["arn"]), f"cluster arn {first['arn']!r} does not match {arn_re!r}"
    assert first["name"] == name, f"created cluster is named {first['name']!r}, expected {name!r}"

    status = _wait_status(
        pcs, cluster_id, lambda s: s in ("ACTIVE", "CREATE_FAILED"), _budget(ctx, _CREATE_BUDGET_S)
    )
    assert status == "ACTIVE", f"cluster reached {status!r}, expected ACTIVE"
    before = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]

    got = _refusal(lambda: pcs.create_cluster(clientToken=create_token, **params))
    assert got == ("ConflictException", _NAME_TAKEN), f"the same-token CreateCluster gave {got!r}"
    ids = _own_named(pcs, name)
    assert ids == [cluster_id], f"clusters named after the refusal: {len(ids)}, expected exactly the first"
    after = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    assert not changed, f"the refused create changed the cluster's {changed}"
    assert after["status"] == "ACTIVE", f"the cluster is {after['status']!r} after the refusal, expected ACTIVE"

    delete_token = str(uuid.uuid4())
    out = pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=delete_token)
    out.pop("ResponseMetadata", None)
    assert out == {}, f"DeleteCluster returned {out!r}, expected an empty result"
    again = pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=delete_token)
    again.pop("ResponseMetadata", None)
    assert again == out, f"the same-token DeleteCluster returned {again!r}, the first returned {out!r}"
    fresh = pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=str(uuid.uuid4()))
    fresh.pop("ResponseMetadata", None)
    assert fresh == {}, f"a new-token DeleteCluster while the cluster deletes returned {fresh!r}, expected an empty result"

    _wait_status(pcs, cluster_id, lambda s: s is None, _budget(ctx, _DELETE_BUDGET_S))
    got = _refusal(lambda: pcs.get_cluster(clusterIdentifier=cluster_id))
    assert got == ("ResourceNotFoundException", _GONE), f"GetCluster on the deleted cluster gave {got!r}"
    assert _own_named(pcs, name) == [], "the deleted cluster is still listed"
    got = _refusal(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=str(uuid.uuid4())))
    assert got == ("ResourceNotFoundException", _GONE), f"a new-token DeleteCluster after deletion gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
