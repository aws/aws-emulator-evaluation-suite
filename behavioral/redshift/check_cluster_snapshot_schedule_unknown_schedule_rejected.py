"""cluster-snapshot-schedule-unknown-schedule-rejected."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-schedule-unknown-schedule-rejected"
GROUP = "snapshot-schedule"
SERVICES = ["redshift"]

_CLUSTER_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


def _refusal(fn):
    """(code, message, status) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _small_single_node_type(rs) -> str:
    """The smallest node type the region offers for a single-node cluster."""
    offered = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate():
        for opt in page["OrderableClusterOptions"]:
            if opt.get("ClusterType") in (None, "single-node"):
                offered.add(opt["NodeType"])
    for candidate in ("ra3.large", "ra3.xlplus", "dc2.large"):
        if candidate in offered:
            return candidate
    raise AssertionError(f"no small single-node type is orderable; offered {sorted(offered)!r}")


def _poll(ctx, read, done, what: str, *, reserve_s: float = 420.0):
    """Read until ``done(value)`` holds, within the check's remaining time less ``reserve_s``."""
    left = ctx.time_left()
    budget = max(60.0, (left if left is not None else 1800.0) - reserve_s)
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _cluster(rs, cluster_id):
    return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]


def _delete_cluster_and_wait(ctx, rs, cluster_id) -> None:
    """Delete the cluster, waiting out a schedule change still in flight, then wait until gone."""
    for attempt in range(8):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState" or attempt == 7:
                raise
        time.sleep(min(60.0, 5.0 * 2 ** attempt))
    left = ctx.time_left()
    deadline = time.monotonic() + max(120.0, (left if left is not None else 900.0) - 30.0)
    status = None
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            status = _cluster(rs, cluster_id)["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"cluster {cluster_id} still present with status {status!r}")


def _delete_while_busy(delete, busy: str, gone: str) -> None:
    """Run ``delete``; retry with backoff while ``busy`` says a dependent is still going away."""
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 7:
                raise
        time.sleep(min(60.0, 5.0 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyClusterSnapshotSchedule refuses an unknown schedule, or a disassociation with none
    attached, with SnapshotScheduleNotFound and leaves the cluster's association unchanged,
    while the account's own schedule attaches and reads back on the cluster.
    """
    rs = ctx.client("redshift")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    subnet_group = ctx.unique_name("sim2real-behav-rssg-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group,
        Description="sim2real snapshot schedule subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _delete_while_busy(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=subnet_group),
        "InvalidClusterSubnetGroupStateFault", "ClusterSubnetGroupNotFoundFault"))

    schedule = ctx.unique_name("sim2real-behav-rsched-")
    created = rs.create_snapshot_schedule(
        ScheduleIdentifier=schedule,
        ScheduleDefinitions=["rate(12 hours)"],
        ScheduleDescription="sim2real twice-daily snapshots",
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _delete_while_busy(
        lambda: rs.delete_snapshot_schedule(ScheduleIdentifier=schedule),
        "InvalidClusterSnapshotScheduleState", "SnapshotScheduleNotFound"))
    assert created["ScheduleIdentifier"] == schedule, f"schedule id {created['ScheduleIdentifier']!r}"

    cluster_id = ctx.unique_name("sim2real-behav-rsc-")
    alphabet = string.ascii_letters + string.digits
    db_password = "Kp4" + "".join(secrets.choice(alphabet) for _ in range(16))
    made = rs.create_cluster(
        ClusterIdentifier=cluster_id,
        NodeType=_small_single_node_type(rs),
        ClusterType="single-node",
        MasterUsername="schedowner",
        MasterUserPassword=db_password,
        PubliclyAccessible=False,
        ClusterSubnetGroupName=subnet_group,
        Tags=tag,
    )["Cluster"]
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(ctx, rs, cluster_id), holds_earlier=True)
    assert _CLUSTER_ID.match(made["ClusterIdentifier"]), f"cluster id {made['ClusterIdentifier']!r}"

    _poll(ctx, lambda: _cluster(rs, cluster_id)["ClusterStatus"], lambda s: s == "available",
          "the cluster becoming available")

    missing = ctx.unique_name("sim2real-behav-rsched-gone-")
    code, msg, status = _refusal(lambda: rs.modify_cluster_snapshot_schedule(
        ClusterIdentifier=cluster_id, ScheduleIdentifier=missing))
    assert (code, status) == ("SnapshotScheduleNotFound", 400), f"unknown schedule: {code!r} {status!r}"
    assert msg.startswith("Schedule '") and msg.endswith("' not found") and missing in msg, (
        f"unknown schedule message {msg!r}")

    code, msg, status = _refusal(lambda: rs.modify_cluster_snapshot_schedule(
        ClusterIdentifier=cluster_id, DisassociateSchedule=True))
    assert (code, status) == ("SnapshotScheduleNotFound", 400), f"nothing attached: {code!r} {status!r}"
    assert msg.startswith("Schedule is not associated with Cluster ") and msg.endswith(cluster_id), (
        f"nothing attached message {msg!r}")

    before = _cluster(rs, cluster_id)
    assert "SnapshotScheduleIdentifier" not in before, (
        f"a refused call attached a schedule: {before.get('SnapshotScheduleIdentifier')!r}")
    own = rs.describe_snapshot_schedules(ScheduleIdentifier=schedule)["SnapshotSchedules"]
    assert [s.get("AssociatedClusters", []) for s in own] == [[]], f"own schedule before: {own!r}"

    rs.modify_cluster_snapshot_schedule(ClusterIdentifier=cluster_id, ScheduleIdentifier=schedule)
    attached = _poll(
        ctx,
        lambda: rs.describe_snapshot_schedules(ScheduleIdentifier=schedule)["SnapshotSchedules"][0],
        lambda s: [(a["ClusterIdentifier"], a["ScheduleAssociationState"])
                   for a in s.get("AssociatedClusters", [])] == [(cluster_id, "ACTIVE")],
        "the schedule association settling")
    assert attached["AssociatedClusterCount"] == 1, f"associated count {attached!r}"
    assert _cluster(rs, cluster_id).get("SnapshotScheduleIdentifier") == schedule, (
        "the cluster does not name the attached schedule")

    code, msg, status = _refusal(lambda: rs.modify_cluster_snapshot_schedule(
        ClusterIdentifier=cluster_id, ScheduleIdentifier=missing))
    assert (code, status) == ("SnapshotScheduleNotFound", 400), f"while attached: {code!r} {status!r}"
    assert msg.startswith("Schedule '") and msg.endswith("' not found") and missing in msg, (
        f"while attached message {msg!r}")
    after = _cluster(rs, cluster_id)
    assert after.get("SnapshotScheduleIdentifier") == schedule, (
        f"refused swap changed the schedule to {after.get('SnapshotScheduleIdentifier')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
