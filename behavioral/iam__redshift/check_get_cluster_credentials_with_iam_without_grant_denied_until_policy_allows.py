"""get-cluster-credentials-with-iam-without-grant-denied-until-policy-allows."""
from __future__ import annotations

import datetime
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cluster-credentials-with-iam-without-grant-denied-until-policy-allows"
GROUP = "permissions"
SERVICES = ["iam", "redshift"]

_DB_NAME = "dev"
_BASE_POLICY = "describe-own-cluster"
_GRANT_POLICY = "issue-iam-db-credentials"
_CLUSTER_READY_S = 1500.0
_CLUSTER_GONE_S = 1200.0


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected an authorization refusal, the call returned {sorted(out)!r}")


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


def _as_role(ctx, role_arn, session, services):
    """Clients signing as an assumed session of the check's own role (retrying trust propagation)."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    return [ctx.client(s, creds=keys) for s in services]


def _retry_denied(call):
    """Run call(), retrying only AccessDenied while a just-written role policy propagates."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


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
    cluster_id = ctx.unique_name("sim2real-xsvc-gwi-")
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

def _policy(*statements):
    """An identity policy document of (action, resources) allow statements."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": action, "Resource": list(resources)}
            for action, resources in statements
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role without redshift:GetClusterCredentialsWithIAM is refused IAM-mapped database credentials;
    once its policy grants the action on the dbname, the same call issues them for the role's identity.
    """
    iam = ctx.client("iam")
    redshift = ctx.client("redshift")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-xsvc-withiamrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))

    cluster_id = _create_cluster(ctx, redshift)
    cluster_arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:cluster:{cluster_id}"
    dbname_arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:dbname:{cluster_id}/{_DB_NAME}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=_BASE_POLICY,
        PolicyDocument=_policy(("redshift:DescribeClusters", [cluster_arn])),
    )
    session = "withiam-caller"
    role_sts, role_redshift = _as_role(ctx, role_arn, session, ["sts", "redshift"])
    caller_arn = role_sts.get_caller_identity()["Arn"]
    assert caller_arn.endswith(f":assumed-role/{role_name}/{session}"), (
        f"the assumed session is not the check's role: {caller_arn.split(':')[-1]!r}"
    )

    # Positive control: the role's credentials work against this cluster at all.
    seen = _retry_denied(lambda: role_redshift.describe_clusters(ClusterIdentifier=cluster_id))
    assert [c["ClusterIdentifier"] for c in seen["Clusters"]] == [cluster_id], (
        f"DescribeClusters as the role returned {[c['ClusterIdentifier'] for c in seen['Clusters']]!r}"
    )

    denied = _refusal(lambda: role_redshift.get_cluster_credentials_with_iam(
        ClusterIdentifier=cluster_id, DbName=_DB_NAME,
    ))
    code, message = denied
    assert code == "AccessDenied", f"GetClusterCredentialsWithIAM without a grant answered code {code!r}"
    assert message.startswith("User: ") and message.endswith(
        " because no identity-based policy allows the redshift:GetClusterCredentialsWithIAM action"
    ), f"GetClusterCredentialsWithIAM without a grant answered an unexpected message {message!r}"
    assert f"is not authorized to perform: redshift:GetClusterCredentialsWithIAM on resource: {dbname_arn} " in message, (
        "GetClusterCredentialsWithIAM without a grant: the message does not name the action on the refused resource"
    )

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=_GRANT_POLICY,
        PolicyDocument=_policy(("redshift:GetClusterCredentialsWithIAM", [dbname_arn])),
    )
    assert sorted(iam.list_role_policies(RoleName=role_name)["PolicyNames"]) == sorted(
        [_BASE_POLICY, _GRANT_POLICY]
    ), "the grant did not land on the role"

    issued_at = datetime.datetime.now(datetime.timezone.utc)
    creds = _retry_denied(lambda: role_redshift.get_cluster_credentials_with_iam(
        ClusterIdentifier=cluster_id, DbName=_DB_NAME,
    ))
    assert creds["DbUser"] == f"IAMR:{role_name}", (
        f"the database user is not mapped from the role: {creds['DbUser']!r}"
    )
    assert bool(creds.get("DbPassword")), "the issued credentials carry no DbPassword"
    assert creds["Expiration"] > issued_at, (
        f"Expiration {creds['Expiration'].isoformat()} is not after issuance {issued_at.isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
