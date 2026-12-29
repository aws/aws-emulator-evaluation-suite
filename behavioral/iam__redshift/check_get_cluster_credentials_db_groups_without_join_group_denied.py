"""get-cluster-credentials-db-groups-without-join-group-denied."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cluster-credentials-db-groups-without-join-group-denied"
GROUP = "permissions"
SERVICES = ["iam", "redshift"]

_USER = "report_viewer"
_GROUP_NAME = "finance_readers"
_CREDS_POLICY = "issue-credentials"
_JOIN_POLICY = "join-db-group"
_UP_S = 1500.0
_DOWN_S = 1200.0


def _cap(ctx, wanted):
    """A wait bound no longer than the runner allows, never under 5 s."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until(ctx, probe, accept, *, budget_s, label):
    """Read probe() until accept(result); the pause doubles from 2 s up to 30 s."""
    stop = time.monotonic() + _cap(ctx, budget_s)
    pause = 2.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in time; last read {result!r}")
        time.sleep(pause)
        pause = min(2 * pause, 30.0)


def _denied(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be denied but returned keys {sorted(answer)!r}")


def _after_propagation(call):
    """call(), retried with backoff on AccessDenied only, while a new role policy takes effect."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(30, 2 * 2 ** attempt))


def _remove_role(iam, role):
    """Delete each inline policy and then the role; NoSuchEntity means already gone."""
    try:
        names = iam.list_role_policies(RoleName=role)["PolicyNames"]
        for name in names:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _remove_subnet_group(rs, name):
    """Delete the subnet group, backing off while a deleting cluster still holds it."""
    for attempt in range(10):
        try:
            rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterSubnetGroupNotFoundFault":
                return
            if code != "InvalidClusterSubnetGroupStateFault" or attempt == 9:
                raise
            time.sleep(min(60, 5 * 2 ** attempt))


def _remove_cluster(ctx, rs, cluster):
    """Delete the cluster with no final snapshot, then wait until it is no longer found."""
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState" or attempt == 9:
                raise
            time.sleep(min(60, 5 * 2 ** attempt))

    def status():
        try:
            return rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return None
            raise

    _until(ctx, status, lambda s: s is None, budget_s=_DOWN_S, label=f"cluster {cluster} gone")


def _private_cluster(ctx, rs):
    """One ra3.large node in the run's network, not publicly accessible; removed in cleanup."""
    subnets = ctx.unique_name("sim2real-xsvc-jgsub-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnets,
        Description="sim2real subnets for a credentials cluster",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=subnets: _remove_subnet_group(rs, n))
    cluster = ctx.unique_name("sim2real-xsvc-jgdb-").lower()
    # Redshift's service-linked role may still be settling in a fresh account; CreateCluster says so.
    for attempt in range(10):
        try:
            rs.create_cluster(
                ClusterIdentifier=cluster,
                ClusterType="single-node",
                NodeType="ra3.large",
                DBName="warehouse",
                MasterUsername="wh_superuser",
                MasterUserPassword="Zq9" + secrets.token_hex(12),
                PubliclyAccessible=False,
                ClusterSubnetGroupName=subnets,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if "Unable to assume the SLR" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(30, 2 * 2 ** attempt))
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(ctx, rs, c))
    _until(
        ctx,
        lambda: rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"],
        lambda s: s == "available",
        budget_s=_UP_S,
        label=f"cluster {cluster} available",
    )
    return cluster


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetClusterCredentials naming DbGroups needs redshift:JoinGroup on each dbgroup: without it the
    call is denied while the same call without DbGroups succeeds; granted, the group call issues.
    """
    iam = ctx.client("iam")
    rs = ctx.client("redshift")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-jgrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _remove_role(iam, r))

    cluster = _private_cluster(ctx, rs)
    user_arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:dbuser:{cluster}/{_USER}"
    group_arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:dbgroup:{cluster}/{_GROUP_NAME}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_CREDS_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "redshift:GetClusterCredentials", "Resource": user_arn}],
        }),
    )

    session_name = "join-group-probe"
    creds = _after_propagation(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
    )
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    as_role = ctx.client("redshift", creds=keys)
    caller = ctx.client("sts", creds=keys).get_caller_identity()["Arn"]
    assert caller.endswith(f":assumed-role/{role}/{session_name}"), (
        f"the session is not the check's role: {caller.rsplit(':', 1)[-1]!r}"
    )

    # Control: the credentials grant alone issues a login that joins no group.
    plain = _after_propagation(lambda: as_role.get_cluster_credentials(
        ClusterIdentifier=cluster, DbUser=_USER,
    ))
    assert plain["DbUser"] == f"IAM:{_USER}", f"the call without DbGroups issued DbUser {plain['DbUser']!r}"

    code, message = _denied(lambda: as_role.get_cluster_credentials(
        ClusterIdentifier=cluster, DbUser=_USER, DbGroups=[_GROUP_NAME],
    ))
    assert code == "AccessDenied", f"DbGroups without JoinGroup answered {code!r}"
    assert message == (
        f"User: {caller} is not authorized to perform: redshift:JoinGroup on resource: "
        f"{group_arn} because no identity-based policy allows the redshift:JoinGroup action"
    ), f"DbGroups without JoinGroup answered message {message!r}"

    iam.put_role_policy(
        RoleName=role,
        PolicyName=_JOIN_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "redshift:JoinGroup", "Resource": group_arn}],
        }),
    )
    policies = sorted(iam.list_role_policies(RoleName=role)["PolicyNames"])
    assert policies == sorted([_CREDS_POLICY, _JOIN_POLICY]), f"the role holds policies {policies!r}"

    joined = _after_propagation(lambda: as_role.get_cluster_credentials(
        ClusterIdentifier=cluster, DbUser=_USER, DbGroups=[_GROUP_NAME],
    ))
    # The issued name carries the joined group after the user.
    assert joined["DbUser"] == f"IAM:{_USER}:{_GROUP_NAME}", f"the DbGroups call issued DbUser {joined['DbUser']!r}"
    assert bool(joined.get("DbPassword")), "the DbGroups credentials carry no DbPassword"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
