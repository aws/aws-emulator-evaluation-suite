"""update-cluster-config-partial-auto-mode-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-config-partial-auto-mode-rejected"
GROUP = "auto-mode-config"
SERVICES = ["ec2", "eks"]

_CLUSTER_ROLE_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_NO_UPDATE_TYPE = "The type for cluster update was not provided."
_NOT_AUTO_MODE = (
    "Cannot modify EKS Auto Mode configuration. Auto Mode is not enabled on this cluster."
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 120.0))
    return time.monotonic() + budget


def _poll(read, done, *, until: float, what: str, step: float = 2.0):
    """Read until ``done(value)``; read first, back off from 2 s up to 30 s."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what} not reached in time; last read {value!r}")
        time.sleep(step)
        step = min(step * 1.5, 30.0)


def _delete_cluster(eks, name: str) -> None:
    eks.delete_cluster(name=name)
    until = time.monotonic() + 900
    step = 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"cluster {name} still present after its delete")
        time.sleep(step)
        step = min(step * 1.5, 30.0)


def _vpc_released(ec2, vpc_id: str) -> bool:
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["NetworkInterfaces"]
    groups = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]
    return not enis and all(g["GroupName"] == "default" for g in groups)


def _await_vpc_released(ec2, vpc_id: str) -> None:
    """Wait until the cluster's interfaces and security group have left the VPC."""
    until = time.monotonic() + 900
    step = 2.0
    while not _vpc_released(ec2, vpc_id):
        if time.monotonic() > until:
            raise AssertionError(f"network interfaces or groups still hold VPC {vpc_id}")
        time.sleep(step)
        step = min(step * 1.5, 30.0)


def _delete_role(iam, role: str) -> None:
    iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_ROLE_POLICY)
    iam.delete_role(RoleName=role)


def _schedule_key_deletion(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _create_cluster(eks, until: float, **kwargs) -> dict:
    """CreateCluster, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(10):
        try:
            return eks.create_cluster(**kwargs)["cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (
                err["Code"] == "InvalidParameterException"
                and "assume" in err.get("Message", "").lower()
            )
            if not propagating or attempt == 9 or time.monotonic() > until:
                raise
            time.sleep(min(2.0 * 2**attempt, 30.0))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateClusterConfig refuses Auto Mode compute without block storage and load balancing as
    an update of no type, the three together on a cluster without Auto Mode as InvalidRequest, and
    leaves the cluster unchanged. Enabling all three needs the Auto Mode role policies: not made.
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    until = _deadline(ctx, 1500.0)

    zones = sorted(
        (z for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]),
        key=lambda z: z["ZoneId"],
    )
    assert len(zones) >= 2, f"need two available zones, found {[z['ZoneId'] for z in zones]!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))

    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.61.{index * 16}.0/20",
            AvailabilityZone=zone["ZoneName"],
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"
        ))
        subnet_ids.append(subnet_id)

    role = ctx.unique_name("sim2real-xsvc-eksrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "eks.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not of the role's form: {role_arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda r=role: _delete_role(iam, r), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CLUSTER_ROLE_POLICY)

    key_arn = kms.create_key(
        Description="sim2real-xsvc cluster secrets key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    key_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_form, key_arn), f"CreateKey returned an ARN of length {len(key_arn)}"
    # Registered before the cluster, so it runs only after the cluster's delete has finished.
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    # Runs after the cluster's delete: the subnets and key outlast the cluster's interfaces.
    ctx.on_cleanup(lambda v=vpc_id: _await_vpc_released(ec2, v))
    name = ctx.unique_name("sim2real-xsvc-eks-")[:100]
    _create_cluster(
        eks,
        until,
        name=name,
        roleArn=role_arn,
        resourcesVpcConfig={"subnetIds": subnet_ids, "endpointPublicAccess": True},
        accessConfig={"authenticationMode": "CONFIG_MAP"},
        encryptionConfig=[{"provider": {"keyArn": key_arn}}],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_cluster(eks, n), "ResourceNotFoundException"))

    cluster = _poll(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        until=until, what=f"cluster {name} ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster settled in {cluster['status']!r}"

    # An encryption entry sent without resources is described with the default ["secrets"].
    stored = cluster.get("encryptionConfig")
    assert stored == [{"resources": ["secrets"], "provider": {"keyArn": key_arn}}], (
        f"encryption config sent without resources was described as {stored!r}"
    )

    vpc_cfg = cluster["resourcesVpcConfig"]
    assert vpc_cfg["vpcId"] == vpc_id, f"cluster placed in VPC {vpc_cfg['vpcId']!r}"
    assert sorted(vpc_cfg["subnetIds"]) == sorted(subnet_ids), (
        f"cluster subnets {vpc_cfg['subnetIds']!r}"
    )
    group_id = vpc_cfg["clusterSecurityGroupId"]
    groups = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert [g["VpcId"] for g in groups] == [vpc_id], (
        f"cluster security group lives in {[g['VpcId'] for g in groups]!r}"
    )

    # Positive control: the same operation on the same cluster succeeds for a legal change.
    control = eks.update_cluster_config(
        name=name, accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"}
    )["update"]
    control_id = control["id"]
    assert isinstance(control_id, str) and control_id, f"control update id {control_id!r}"
    finished = _poll(
        lambda: eks.describe_update(name=name, updateId=control_id)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        until=until, what=f"access config update on {name}",
    )
    assert finished["status"] == "Successful", f"control update ended {finished!r}"
    settled = _poll(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] == "ACTIVE",
        until=until, what=f"cluster {name} ACTIVE after the control update",
    )
    mode = settled["accessConfig"]["authenticationMode"]
    assert mode == "API_AND_CONFIG_MAP", f"authentication mode after the control is {mode!r}"
    compute_before = settled.get("computeConfig")
    storage_before = settled.get("storageConfig")
    network_before = settled.get("kubernetesNetworkConfig")

    # Auto Mode compute alone, without block storage and load balancing beside it.
    got = _refusal(lambda: eks.update_cluster_config(
        name=name, computeConfig={"enabled": True}
    ))
    assert got == ("InvalidParameterException", _NO_UPDATE_TYPE), (
        f"enabling compute alone was answered {got!r}"
    )

    # Compute and block storage together, with load balancing left out.
    got = _refusal(lambda: eks.update_cluster_config(
        name=name,
        computeConfig={"enabled": True},
        storageConfig={"blockStorage": {"enabled": True}},
    ))
    assert got == ("InvalidParameterException", _NO_UPDATE_TYPE), (
        f"enabling compute and block storage without load balancing was answered {got!r}"
    )

    # All three together are read as an Auto Mode change, refused on the cluster's state instead.
    got = _refusal(lambda: eks.update_cluster_config(
        name=name,
        computeConfig={"enabled": False},
        storageConfig={"blockStorage": {"enabled": False}},
        kubernetesNetworkConfig={"elasticLoadBalancing": {"enabled": False}},
    ))
    assert got == ("InvalidRequestException", _NOT_AUTO_MODE), (
        f"compute, block storage and load balancing sent together were answered {got!r}"
    )

    after = eks.describe_cluster(name=name)["cluster"]
    assert after["status"] == "ACTIVE", f"cluster status after the refusal is {after['status']!r}"
    assert after.get("computeConfig") == compute_before, (
        f"compute config moved from {compute_before!r} to {after.get('computeConfig')!r}"
    )
    assert after.get("storageConfig") == storage_before, (
        f"storage config moved from {storage_before!r} to {after.get('storageConfig')!r}"
    )
    assert after.get("kubernetesNetworkConfig") == network_before, (
        f"network config moved from {network_before!r} to {after.get('kubernetesNetworkConfig')!r}"
    )
    update_ids = eks.list_updates(name=name)["updateIds"]
    assert update_ids == [control_id], (
        f"updates recorded on the cluster: {len(update_ids)} (expected only the control)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
