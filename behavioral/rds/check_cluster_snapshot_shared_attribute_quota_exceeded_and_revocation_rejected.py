"""cluster-snapshot-shared-attribute-quota-exceeded-and-revocation-rejected."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-shared-attribute-quota-exceeded-and-revocation-rejected"
GROUP = "visibility-timeout-ttl"
SERVICES = ["rds"]


# sweep:never — ModifyDBClusterSnapshotAttribute grants restore access on the check's snapshot to a 12-digit account the run does not own, which may belong to a stranger
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """ModifyDBClusterSnapshotAttribute rejects sharing a cluster snapshot with over 20 accounts
    (exact SharedSnapshotQuotaExceeded message) and leaves the share list empty; a within-quota
    share then revoke shows and then removes the account in DescribeDBClusterSnapshotAttributes."""
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-snapquota-")
    password = _rand_password()

    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        MasterUsername="s2radmin",
        MasterUserPassword=password,
        DeletionProtection=False,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    )
    _wait_cluster_status(ctx, cluster_id, "available", timeout_s=900)

    snapshot_id = ctx.unique_name("sim2real-snapquota-snap-")
    rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snapshot_id, DBClusterIdentifier=cluster_id
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snapshot_id)
    )
    _wait_snapshot_status(ctx, snapshot_id, "available", timeout_s=900)

    # 21 accounts in a single call: one over the quota of 20.
    over_quota_accounts = [_fake_account_id(i) for i in range(21)]
    code, message = _error_detail(
        lambda: rds.modify_db_cluster_snapshot_attribute(
            DBClusterSnapshotIdentifier=snapshot_id,
            AttributeName="restore",
            ValuesToAdd=over_quota_accounts,
        )
    )
    assert code == "SharedSnapshotQuotaExceeded", f"unexpected error code {code!r}: {message!r}"
    expected = "A snapshot cannot be shared with more than 20 customers."
    assert message == expected, f"unexpected message: {message!r} (expected {expected!r})"

    # Effect absent: none of the 21 accounts were added.
    attrs_after_reject = _restore_values(ctx, snapshot_id)
    assert attrs_after_reject == [], (
        f"expected no shared accounts after a rejected over-quota share, got {attrs_after_reject!r}"
    )

    # Control: a single within-quota share succeeds and is visible ...
    one_account = _fake_account_id(9999)
    rds.modify_db_cluster_snapshot_attribute(
        DBClusterSnapshotIdentifier=snapshot_id,
        AttributeName="restore",
        ValuesToAdd=[one_account],
    )
    shared = _wait_restore_values(ctx, snapshot_id, expect_present=one_account, timeout_s=120)
    assert one_account in shared, f"expected {one_account} visible after sharing, got {shared!r}"

    # ... and revoking it closes its visibility window promptly.
    rds.modify_db_cluster_snapshot_attribute(
        DBClusterSnapshotIdentifier=snapshot_id,
        AttributeName="restore",
        ValuesToRemove=[one_account],
    )
    after_revoke = _wait_restore_values(ctx, snapshot_id, expect_absent=one_account, timeout_s=120)
    assert one_account not in after_revoke, (
        f"expected {one_account} gone after revocation, still present in {after_revoke!r}"
    )


def _rand_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "Aa1" + "".join(secrets.choice(alphabet) for _ in range(16))


def _fake_account_id(n: int) -> str:
    return f"{100000000000 + n:012d}"


def _error_detail(fn):
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001 - classify below
        response = getattr(exc, "response", None)
        if response is not None:
            error = response.get("Error", {})
            return error.get("Code"), error.get("Message")
        raise
    raise AssertionError(
        f"expected the call to be rejected, but it succeeded and returned {result!r}"
    )


def _wait_cluster_status(ctx, cluster_id, target_status, timeout_s=900, poll_s=20) -> dict:
    rds = ctx.client("rds")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        if last["Status"] == target_status:
            return last
        time.sleep(poll_s)
    raise AssertionError(
        f"cluster {cluster_id} never reached {target_status!r}, last status {last and last['Status']!r}"
    )


def _wait_snapshot_status(ctx, snapshot_id, target_status, timeout_s=900, poll_s=20) -> dict:
    rds = ctx.client("rds")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snapshot_id)[
            "DBClusterSnapshots"
        ][0]
        if last["Status"] == target_status:
            return last
        time.sleep(poll_s)
    raise AssertionError(
        f"snapshot {snapshot_id} never reached {target_status!r}, "
        f"last status {last and last['Status']!r}"
    )


def _restore_values(ctx, snapshot_id) -> list[str]:
    rds = ctx.client("rds")
    result = rds.describe_db_cluster_snapshot_attributes(
        DBClusterSnapshotIdentifier=snapshot_id
    )["DBClusterSnapshotAttributesResult"]
    for attr in result.get("DBClusterSnapshotAttributes", []):
        if attr["AttributeName"] == "restore":
            return list(attr.get("AttributeValues", []))
    return []


def _wait_restore_values(
    ctx, snapshot_id, expect_present=None, expect_absent=None, timeout_s=120, poll_s=10
):
    deadline = time.monotonic() + timeout_s
    last: list[str] = []
    while time.monotonic() < deadline:
        last = _restore_values(ctx, snapshot_id)
        if expect_present is not None and expect_present in last:
            return last
        if expect_absent is not None and expect_absent not in last:
            return last
        time.sleep(poll_s)
    return last


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
