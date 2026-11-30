"""slurm-auth-key-secret-read-refused-after-cluster-delete."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slurm-auth-key-secret-read-refused-after-cluster-delete"
GROUP = "cross-service"
SERVICES = ["pcs", "secretsmanager"]

_CLUSTER_BUDGET_S = 1500.0
_ENI_BUDGET_S = 300.0
_PURGE_BUDGET_S = 180.0


def _left(ctx, cap_s):
    """The smaller of ``cap_s`` and what the runner still allows, less a margin for teardown."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(0.0, min(cap_s, remaining - 30.0))


def _cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_cluster(ctx, pcs, cluster_id, settled):
    deadline = time.monotonic() + _left(ctx, _CLUSTER_BUDGET_S)
    pause = 2.0
    while True:
        cluster = _cluster_or_none(pcs, cluster_id)
        if settled(cluster):
            return cluster
        if time.monotonic() > deadline:
            state = None if cluster is None else cluster.get("status")
            raise AssertionError(f"cluster wait ran out of time; last status {state!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _drop_cluster(ctx, pcs, cluster_id):
    cluster = _cluster_or_none(pcs, cluster_id)
    if cluster is None:
        return
    if cluster["status"] != "DELETING":
        try:
            pcs.delete_cluster(clusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _await_cluster(ctx, pcs, cluster_id, lambda c: c is None)


def _await_subnet_empty(ctx, ec2, subnet_id):
    """A deleted cluster's interfaces leave the subnet asynchronously."""
    deadline = time.monotonic() + _left(ctx, _ENI_BUDGET_S)
    pause = 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} interface(s) still in the subnet after the cluster went")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _ec2_delete(fn, *not_found):
    attempt = 0
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code != "DependencyViolation" or attempt >= 8:
                raise
        attempt += 1
        time.sleep(min(2 ** attempt, 30))


def _lookup(fn):
    """(code, message) ``fn`` raises, or ("answered", None) while it still succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return "answered", None


def _refusal(fn):
    """(code, message) of a refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned keys {sorted(result)!r}")


# Test-only network in RFC 1918 space; nothing in it is reachable from outside the group.
@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Slurm cluster's authKey is the AWSCURRENT version of a pcs-owned secret holding a base64
    key; deleting the cluster removes that secret, and reading the key is then refused.

    Reference: https://docs.aws.amazon.com/pcs/latest/userguide/working-with_clusters_secrets.html
    Reference: https://docs.aws.amazon.com/pcs/latest/userguide/working-with_clusters_secrets_get.html
    """
    ec2 = ctx.client("ec2")
    pcs = ctx.client("pcs")
    sm = ctx.client("secretsmanager")
    label = ctx.unique_name("sim2real-xsvc-slurmkey")
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_delete(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.91.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        lambda: _ec2_delete(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )

    group_id = ec2.create_security_group(
        GroupName=label,
        Description="sim2real slurm controller group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _ec2_delete(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    # CreateCluster requires an inbound rule; this one admits only members of the same group.
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": group_id}]}],
    )

    cluster_id = pcs.create_cluster(
        clusterName=label,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [group_id]},
        tags={"sim2real": CHECK},
    )["cluster"]["id"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, pcs, cluster_id))
    # A generated cluster id is pcs_ followed by alphanumerics (AWS::PCS::Cluster Id pattern).
    assert re.fullmatch(r"pcs_[a-zA-Z0-9]+", cluster_id), (
        f"CreateCluster returned an id of length {len(cluster_id)} that is not pcs_ plus alphanumerics"
    )

    cluster = _await_cluster(ctx, pcs, cluster_id, lambda c: c is None or c["status"] != "CREATING")
    assert cluster is not None and cluster["status"] == "ACTIVE", (
        f"cluster settled at {None if cluster is None else cluster['status']!r}, expected 'ACTIVE'"
    )

    auth = cluster.get("slurmConfiguration", {}).get("authKey") or {}
    assert auth.get("secretArn") and auth.get("secretVersion"), (
        f"an ACTIVE Slurm cluster reported no authKey secretArn and secretVersion: keys {sorted(auth)!r}"
    )
    key_arn = auth["secretArn"]
    key_version = auth["secretVersion"]
    arn_head = key_arn.split(":", 6)[:6]
    assert arn_head == ["arn", "aws", "secretsmanager", ctx.region, ctx.account, "secret"], (
        f"authKey.secretArn is not a secret in this account and Region; head has {len(arn_head)} parts"
    )

    # Positive control: while the cluster is ACTIVE, its key is the secret's readable current version.
    meta = sm.describe_secret(SecretId=key_arn)
    assert meta["ARN"] == key_arn, "DescribeSecret on authKey.secretArn answered for a different secret"
    assert meta["Name"].startswith("pcs!") and cluster_id in meta["Name"], (
        f"the cluster secret's name should carry the pcs! prefix and the cluster id; "
        f"prefix was {meta['Name'][:4]!r}, id present {cluster_id in meta['Name']!r}"
    )
    assert meta.get("OwningService") == "pcs", f"OwningService was {meta.get('OwningService')!r}, expected 'pcs'"
    stages = meta.get("VersionIdsToStages", {}).get(key_version)
    assert stages == ["AWSCURRENT"], f"authKey.secretVersion carries stages {stages!r}, expected ['AWSCURRENT']"
    assert "DeletedDate" not in meta, "the secret of an ACTIVE cluster is already marked for deletion"

    current = sm.get_secret_value(SecretId=key_arn, VersionStage="AWSCURRENT")
    assert current["VersionId"] == key_version, "AWSCURRENT resolved to a version other than authKey.secretVersion"
    encoded = current.get("SecretString")
    assert encoded, "the cluster secret has no SecretString"
    decoded = base64.b64decode(encoded, validate=True)
    assert len(decoded) > 0, "the cluster secret's SecretString decoded to zero bytes"

    pcs.delete_cluster(clusterIdentifier=cluster_id)
    gone = _await_cluster(ctx, pcs, cluster_id, lambda c: c is None)
    assert gone is None, "GetCluster still answers for the deleted cluster"

    # The owner removes the secret with the cluster; the removal completes asynchronously.
    deadline = time.monotonic() + _left(ctx, _PURGE_BUDGET_S)
    while True:
        seen = _lookup(lambda: sm.describe_secret(SecretId=key_arn))
        if seen[0] != "answered" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the deleted cluster's secret still answered DescribeSecret: {seen!r}"
    )

    code, message = _refusal(lambda: sm.get_secret_value(SecretId=key_arn, VersionId=key_version))
    assert code == "ResourceNotFoundException", f"reading the deleted cluster's key gave {code!r}: {message!r}"
    assert message == "Secrets Manager can't find the specified secret.", (
        f"unexpected refusal message for the deleted cluster's key: {message!r}"
    )

    _await_subnet_empty(ctx, ec2, subnet_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
