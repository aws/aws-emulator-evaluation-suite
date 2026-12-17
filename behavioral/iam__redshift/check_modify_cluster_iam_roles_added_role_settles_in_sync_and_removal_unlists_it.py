"""modify-cluster-iam-roles-added-role-settles-in-sync-and-removal-unlists-it."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-iam-roles-added-role-settles-in-sync-and-removal-unlists-it"
GROUP = "iam-roles"
SERVICES = ["iam", "redshift"]

_CLUSTER_READY_S = 1500.0
_CLUSTER_GONE_S = 1200.0


def _backoff_until(read, done, *, budget_s, what):
    """Call read() until done(value); waits grow from 2 s to 30 s. Raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)




def _drop_role(iam, name):
    """Delete the role's inline policies, then the role; a missing role is already gone."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_subnet_group(redshift, name):
    """Delete the subnet group, waiting while a cluster that is still deleting holds it."""
    for attempt in range(10):
        try:
            redshift.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterSubnetGroupNotFoundFault":
                return
            if code != "InvalidClusterSubnetGroupStateFault" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))


def _drop_cluster(redshift, cluster_id):
    """Delete the cluster without a final snapshot and wait until DescribeClusters no longer finds it."""
    for attempt in range(10):
        try:
            redshift.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))

    def gone():
        try:
            redshift.describe_clusters(ClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return True
            raise
        return False

    _backoff_until(gone, bool, budget_s=_CLUSTER_GONE_S, what=f"cluster {cluster_id} deleted")


def _create_cluster(ctx, redshift):
    """A single-node cluster in the run's network, private, deleted (and waited gone) in cleanup."""
    group = ctx.unique_name("sim2real-xsvc-rsg-")
    redshift.create_cluster_subnet_group(
        ClusterSubnetGroupName=group,
        Description="sim2real cluster subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(redshift, group))
    cluster_id = ctx.unique_name("sim2real-xsvc-mir-")
    # The first cluster in an account creates Redshift's service-linked role; CreateCluster refuses
    # with this message until that role can be assumed.
    for attempt in range(10):
        try:
            redshift.create_cluster(
                ClusterIdentifier=cluster_id,
                ClusterType="single-node",
                NodeType="ra3.large",
                DBName="dev",
                MasterUsername="clusteradmin",
                MasterUserPassword="Aa1" + secrets.token_hex(12),
                PubliclyAccessible=False,
                ClusterSubnetGroupName=group,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if "Unable to assume the SLR" not in message or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    ctx.on_cleanup(lambda: _drop_cluster(redshift, cluster_id))
    _backoff_until(
        lambda: redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]["ClusterStatus"],
        lambda status: status == "available",
        budget_s=_CLUSTER_READY_S,
        what=f"cluster {cluster_id} available",
    )
    return cluster_id

def _association(redshift, cluster_id, role_arn):
    """(cluster status, the role's ApplyStatus or None) as DescribeClusters reports them."""
    cluster = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    status = [r["ApplyStatus"] for r in cluster.get("IamRoles", []) if r["IamRoleArn"] == role_arn]
    return cluster["ClusterStatus"], (status[0] if status else None)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role IAM created and ModifyClusterIamRoles adds is listed on the cluster under IAM's own
    ARN and settles at in-sync; removing it settles with the role no longer listed.
    """
    iam = ctx.client("iam")
    redshift = ctx.client("redshift")

    role_name = ctx.unique_name("sim2real-xsvc-mirrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "redshift.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Registered before the cluster, so the role outlives the cluster's delete.
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    cluster_id = _create_cluster(ctx, redshift)
    before = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    assert role_arn not in [r["IamRoleArn"] for r in before.get("IamRoles", [])], (
        "a freshly created cluster already lists the role"
    )

    added = redshift.modify_cluster_iam_roles(ClusterIdentifier=cluster_id, AddIamRoles=[role_arn])
    started = [r for r in added["Cluster"].get("IamRoles", []) if r["IamRoleArn"] == role_arn]
    assert len(started) == 1, f"the add response lists the role {len(started)} times"
    assert started[0]["ApplyStatus"] in ("adding", "in-sync"), (
        f"the add response's ApplyStatus is {started[0]['ApplyStatus']!r}"
    )

    settled = _backoff_until(
        lambda: _association(redshift, cluster_id, role_arn),
        lambda pair: pair == ("available", "in-sync"),
        budget_s=_CLUSTER_READY_S,
        what="the added role in-sync on an available cluster",
    )
    assert settled == ("available", "in-sync"), f"association settled as {settled!r}"

    removed = redshift.modify_cluster_iam_roles(ClusterIdentifier=cluster_id, RemoveIamRoles=[role_arn])
    leaving = [r["ApplyStatus"] for r in removed["Cluster"].get("IamRoles", []) if r["IamRoleArn"] == role_arn]
    assert leaving in ([], ["removing"]), f"the remove response shows the role as {leaving!r}"

    final = _backoff_until(
        lambda: _association(redshift, cluster_id, role_arn),
        lambda pair: pair == ("available", None),
        budget_s=_CLUSTER_READY_S,
        what="the removed role gone from an available cluster",
    )
    assert final == ("available", None), f"after removal the association reads {final!r}"
    assert iam.get_role(RoleName=role_name)["Role"]["Arn"] == role_arn, (
        "removing the association changed the IAM role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
