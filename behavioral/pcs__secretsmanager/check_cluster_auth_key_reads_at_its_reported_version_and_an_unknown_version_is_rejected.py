"""cluster-auth-key-reads-at-its-reported-version-and-an-unknown-version-is-rejected."""

from __future__ import annotations

import base64
import binascii
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-auth-key-reads-at-its-reported-version-and-an-unknown-version-is-rejected"
GROUP = "cross-service"
SERVICES = ["pcs", "secretsmanager"]

_CREATE_BUDGET_S = 1200.0
_DELETE_BUDGET_S = 900.0
_ENI_BUDGET_S = 600.0
# The generated form of the model's ClusterIdentifier pattern.
_CLUSTER_ID = re.compile(r"pcs_[a-zA-Z0-9]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone.

    DependencyViolation is retried with backoff: a deleted cluster's network interface is
    released after the cluster is gone."""

    def run_undo() -> None:
        for attempt in range(9):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 8:
                    raise
            time.sleep(min(2 ** (attempt + 1), 30))

    return run_undo


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where a refusal was expected")


def _bounded(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return budget_s if left is None else max(1.0, min(budget_s, left - 30.0))


def _cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_active(ctx, pcs, cluster_id) -> dict:
    deadline = time.monotonic() + _bounded(ctx, _CREATE_BUDGET_S)
    while True:
        cluster = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
        if cluster["status"] == "ACTIVE":
            return cluster
        if cluster["status"] == "CREATE_FAILED":
            raise AssertionError(f"cluster ended CREATE_FAILED: {cluster.get('errorInfo')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {cluster['status']!r} at the deadline")
        time.sleep(2)


def _delete_and_wait_gone(ctx, pcs, cluster_id, budget_s: float) -> None:
    """Delete the cluster once it is deletable and wait until GetCluster no longer finds it."""
    deadline = time.monotonic() + _bounded(ctx, budget_s)
    requested = False
    while True:
        cluster = _cluster_or_none(pcs, cluster_id)
        if cluster is None:
            return
        if not requested and cluster["status"] in ("ACTIVE", "CREATE_FAILED", "UPDATE_FAILED"):
            pcs.delete_cluster(clusterIdentifier=cluster_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {cluster['status']!r} after its delete budget")
        time.sleep(2)


def _wait_subnet_free(ctx, ec2, subnet_id) -> None:
    """The cluster's network interface is released after the cluster is gone."""
    deadline = time.monotonic() + _bounded(ctx, _ENI_BUDGET_S)
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} network interface(s) still in the subnet")
        time.sleep(2)


def _network(ctx, ec2, name):
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.71.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
    )
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real cluster controller interface",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
    )
    own = [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg_id}]}]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=own)
    ec2.authorize_security_group_egress(GroupId=sg_id, IpPermissions=own)
    return subnet_id, sg_id


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetCluster's authKey secretArn and secretVersion read the cluster's base64 Slurm key.

    A version id the cluster never reported is refused; the reported version still reads the same.
    Reference: https://docs.aws.amazon.com/pcs/latest/userguide/working-with_clusters_secrets_get.html
    """
    ec2 = ctx.client("ec2")
    pcs = ctx.client("pcs")
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-key").replace("_", "-")
    subnet_id, sg_id = _network(ctx, ec2, name)

    cluster_id = pcs.create_cluster(
        clusterName=name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [sg_id]},
        tags={"sim2real": CHECK},
    )["cluster"]["id"]
    ctx.on_cleanup(lambda c=cluster_id: _delete_and_wait_gone(ctx, pcs, c, _DELETE_BUDGET_S))
    assert _CLUSTER_ID.fullmatch(cluster_id), (
        f"CreateCluster returned an id of {len(cluster_id)} characters outside pcs_[a-zA-Z0-9]+"
    )

    cluster = _wait_active(ctx, pcs, cluster_id)
    auth = cluster.get("slurmConfiguration", {}).get("authKey")
    assert auth and auth.get("secretArn") and auth.get("secretVersion"), (
        f"an ACTIVE cluster reported no authKey secretArn/secretVersion: {auth!r}"
    )
    secret_arn, version = auth["secretArn"], auth["secretVersion"]
    try:
        assert str(uuid.UUID(version)) == version, "secretVersion is not a lower-case UUID"
    except ValueError as exc:
        raise AssertionError(f"secretVersion of {len(version)} characters is not a UUID") from exc
    parts = secret_arn.split(":")
    assert parts[:3] == ["arn", "aws", "secretsmanager"] and parts[5] == "secret", (
        f"authKey secretArn is not a Secrets Manager secret ARN: {parts[:3] + parts[5:6]!r}"
    )
    assert (parts[3], parts[4] == ctx.account) == (ctx.region, True), (
        f"the key secret lives in Region {parts[3]!r} (own account: {parts[4] == ctx.account}), "
        f"expected the cluster's Region {ctx.region!r} in the caller's account"
    )

    pinned = sm.get_secret_value(SecretId=secret_arn, VersionId=version)
    assert (pinned["ARN"], pinned["VersionId"]) == (secret_arn, version), (
        "GetSecretValue at the reported version answered another secret or version "
        f"(same ARN: {pinned['ARN'] == secret_arn}, same version: {pinned['VersionId'] == version})"
    )
    try:
        key = base64.b64decode(pinned.get("SecretString", ""), validate=True)
    except binascii.Error as exc:
        raise AssertionError(f"the Slurm key is not a base64 string: {exc}") from exc
    assert len(key) > 0, "the Slurm key decoded to no bytes"

    current = sm.get_secret_value(SecretId=secret_arn)
    assert current["VersionId"] == version and "AWSCURRENT" in current["VersionStages"], (
        "the secret's AWSCURRENT read is not the version the cluster reported "
        f"(same version: {current['VersionId'] == version}, stages {current['VersionStages']!r})"
    )
    assert current["SecretString"] == pinned["SecretString"], (
        "the AWSCURRENT read and the reported-version read returned different keys"
    )

    unknown = str(uuid.uuid4())
    got = _error(lambda: sm.get_secret_value(SecretId=secret_arn, VersionId=unknown))
    assert got == (
        "ResourceNotFoundException",
        f"Secrets Manager can't find the specified secret value for VersionId: {unknown}",
    ), f"a version id the cluster never reported answered {got!r}"

    again = sm.get_secret_value(SecretId=secret_arn, VersionId=version)
    assert again["SecretString"] == pinned["SecretString"], (
        "the reported version read a different key after the refused read"
    )

    _delete_and_wait_gone(ctx, pcs, cluster_id, _DELETE_BUDGET_S)
    _wait_subnet_free(ctx, ec2, subnet_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
