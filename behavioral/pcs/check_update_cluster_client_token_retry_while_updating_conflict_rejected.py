"""update-cluster-client-token-retry-while-updating-conflict-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-client-token-retry-while-updating-conflict-rejected"
GROUP = "idempotency"
SERVICES = ["pcs"]

_FAILED = ("CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED", "SUSPENDED")
_IN_PROGRESS = ("CREATING", "UPDATING")
_IDLE_FIRST_S = 1200
_IDLE_SECOND_S = 1500
_UPDATING_CONFLICT = (
    "AWS PCS can't update the cluster you specified because its status is UPDATING. "
    "It must be in ACTIVE, SUSPENDED or UPDATE_FAILED state."
)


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _idle(cluster: dict):
    return (cluster.get("slurmConfiguration") or {}).get("scaleDownIdleTimeInSeconds")


def _update(pcs, cluster_id: str, idle_s: int, token: str) -> dict:
    return pcs.update_cluster(
        clusterIdentifier=cluster_id,
        clientToken=token,
        slurmConfiguration={"scaleDownIdleTimeInSeconds": idle_s},
    )["cluster"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While an UpdateCluster runs, a retry with the same clientToken and parameters and an update
    with a new value are both refused with ConflictException; only the first update takes effect,
    and the refused value is accepted once the cluster is ACTIVE again.
    """
    pcs = ctx.client("pcs")
    net = ctx.network()
    name = ctx.unique_name("sim2real-uc-")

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

    before = _wait_for(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        _until_active,
        "the cluster reaching ACTIVE",
        max(_seconds_left(ctx) - 1200.0, 300.0),
    )
    assert _idle(before) not in (_IDLE_FIRST_S, _IDLE_SECOND_S), f"new cluster idle time is {_idle(before)!r}"

    token = str(uuid.uuid4())
    first = _update(pcs, cluster_id, _IDLE_FIRST_S, token)
    assert first["id"] == cluster_id, f"the update answered for cluster {first['id']!r}"
    # The refusals below are graded against an update the starting call itself reports as running.
    assert first["status"] == "UPDATING", f"the update returned status {first['status']!r}"
    got = _refusal(lambda: _update(pcs, cluster_id, _IDLE_FIRST_S, token))
    assert got == ("ConflictException", _UPDATING_CONFLICT), f"the same-token retry during the update: {got!r}"
    got = _refusal(lambda: _update(pcs, cluster_id, _IDLE_SECOND_S, str(uuid.uuid4())))
    assert got == ("ConflictException", _UPDATING_CONFLICT), f"a new-value update during the update: {got!r}"

    after = _wait_for(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        _until_active,
        "the updated cluster returning to ACTIVE",
        max(_seconds_left(ctx) - 900.0, 300.0),
    )
    assert _idle(after) == _IDLE_FIRST_S, f"GetCluster idle time after the first update is {_idle(after)!r}"

    second = _update(pcs, cluster_id, _IDLE_SECOND_S, str(uuid.uuid4()))
    assert second["id"] == cluster_id, f"the second update answered for cluster {second['id']!r}"
    assert second["status"] in ("UPDATING", "ACTIVE"), f"the second update returned status {second['status']!r}"
    final = _wait_for(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        _until_active,
        "the cluster returning to ACTIVE after the second update",
        max(_seconds_left(ctx) - 600.0, 300.0),
    )
    assert _idle(final) == _IDLE_SECOND_S, f"GetCluster idle time after the second update is {_idle(final)!r}"

    _drop_cluster(pcs, cluster_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
