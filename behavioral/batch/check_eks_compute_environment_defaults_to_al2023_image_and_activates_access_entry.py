"""eks-compute-environment-defaults-to-al2023-image-and-activates-access-entry."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-compute-environment-defaults-to-al2023-image-and-activates-access-entry"
GROUP = "compute-environment"
SERVICES = ["batch"]

_BUDGET_S = 1800
_TAG = "eks-ce-access-entry"
_CIDR = "10.74.0.0/16"
_SUBNET_CIDRS = ("10.74.0.0/24", "10.74.1.0/24")
# A general-purpose (non-GPU) instance type, so the documented default image is EKS_AL2023.
_INSTANCE_TYPE = "m6i.large"
_NAMESPACE = "sim2real-batch"


def _trust(service):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60))


def _wait(read, done, ctx, what, cap_s):
    """Poll ``read()`` from a 2 s interval backing off to 20 s until ``done``; raise on timeout."""
    end = time.monotonic() + _cap(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _retry_dependency(fn, what):
    """Run a network delete, waiting out ENIs the cluster leaves behind for a bounded while."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 60.0)
    raise AssertionError(f"{what} was never deleted")


def _network(ctx, ec2):
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": _TAG}]}]
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), vpc))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the cluster needs two availability zones; found {zones!r}"
    subnets = []
    for cidr, zone in zip(_SUBNET_CIDRS, zones[:2], strict=True):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=cidr,
            AvailabilityZone=zone,
            TagSpecifications=[
                {"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": _TAG}]}
            ],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s), s)
        )
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-eksce-sg-"),
        Description="sim2real batch eks compute environment",
        VpcId=vpc,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": _TAG}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg), sg))
    return subnets, sg


def _role(ctx, iam, prefix, service, policy):
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy_arn = f"arn:{arn.split(':')[1]}:iam::aws:policy/{policy}"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn), "NoSuchEntity"
        )
    )
    return name, arn


def _instance_profile(ctx, iam, role_name):
    name = ctx.unique_name("sim2real-eksce-node-")
    arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": _TAG}]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role_name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=name, RoleName=role_name
            ),
            "NoSuchEntity",
        )
    )
    return arn


def _cluster_state(eks, name):
    try:
        return eks.describe_cluster(name=name)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_cluster(ctx, eks, name):
    """Delete the cluster and wait until it no longer describes."""
    if _cluster_state(eks, name) is None:
        return
    _teardown(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()
    _wait(lambda: _cluster_state(eks, name), lambda c: c is None, ctx, f"cluster {name} gone", 900)


def _create_cluster(ctx, eks, name, role_arn, subnets):
    """Create the cluster, retrying while IAM has not yet propagated its new role."""
    for attempt in range(10):
        try:
            return eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={
                    "authenticationMode": "API_AND_CONFIG_MAP",
                    "bootstrapClusterCreatorAdminPermissions": False,
                },
                tags={"sim2real": _TAG},
            )["cluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(min(2.0 * 1.6**attempt, 20.0))
    raise AssertionError("the cluster create never accepted its role")


def _access_entries(eks, cluster_name):
    pages = eks.get_paginator("list_access_entries").paginate(clusterName=cluster_name)
    return {arn for page in pages for arn in page["accessEntries"]}


def _ce(bat, name):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settled(ce):
    return ce is None or ce.get("status") in ("VALID", "INVALID", "DELETED")


def _drop_ce(ctx, bat, name):
    """Disable, delete and wait until the compute environment is gone."""
    ce = _wait(lambda: _ce(bat, name), _settled, ctx, f"compute environment {name} settled", 600)
    if ce is None or ce.get("status") == "DELETED":
        return
    if ce.get("state") != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _wait(lambda: _ce(bat, name), _settled, ctx, f"compute environment {name} disabled", 600)
    bat.delete_compute_environment(computeEnvironment=name)
    _wait(
        lambda: _ce(bat, name),
        lambda c: c is None or c.get("status") == "DELETED",
        ctx,
        f"compute environment {name} deleted",
        600,
    )


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
    "plane:control",
)
def run(ctx) -> None:
    """A non-GPU EKS compute environment with no image settings reports EKS_AL2023 at the cluster's
    Kubernetes version; on an API_AND_CONFIG_MAP cluster its access entry reports INACTIVE while
    desiredState is DISABLED, and ACTIVE, with the entry on the cluster, once updated to ENABLED.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/eks-ce-ami-selection.html
    Reference: https://docs.aws.amazon.com/batch/latest/userguide/eks-access-entries.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    bat = ctx.client("batch")
    cluster_name = ctx.unique_name("sim2real-eksce-")
    ce_name = ctx.unique_name("sim2real-eksce-ce-")

    subnets, sg = _network(ctx, ec2)
    _, cluster_role = _role(
        ctx, iam, "sim2real-eksce-ctl-", "eks.amazonaws.com", "AmazonEKSClusterPolicy"
    )
    node_role, _ = _role(
        ctx, iam, "sim2real-eksce-wrk-", "ec2.amazonaws.com", "AmazonEKSWorkerNodePolicy"
    )
    profile_arn = _instance_profile(ctx, iam, node_role)

    _create_cluster(ctx, eks, cluster_name, cluster_role, subnets)
    ctx.on_cleanup(lambda: _drop_cluster(ctx, eks, cluster_name))
    cluster = _wait(
        lambda: _cluster_state(eks, cluster_name),
        lambda c: c is not None and c.get("status") in ("ACTIVE", "FAILED"),
        ctx,
        f"cluster {cluster_name} ACTIVE",
        _BUDGET_S,
    )
    assert cluster["status"] == "ACTIVE", f"the cluster ended {cluster['status']!r}"
    version = cluster["version"]
    cluster_arn = cluster["arn"]
    assert re.fullmatch(r"1\.\d+", version), f"cluster version has an unexpected form: {version!r}"

    partition = cluster_role.split(":")[1]
    batch_role = (
        f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/batch.amazonaws.com/"
        "AWSServiceRoleForBatch"
    )

    bat.create_compute_environment(
        computeEnvironmentName=ce_name,
        type="MANAGED",
        state="ENABLED",
        eksConfiguration={
            "eksClusterArn": cluster_arn,
            "kubernetesNamespace": _NAMESPACE,
            "accessEntry": {"desiredState": "DISABLED"},
        },
        computeResources={
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0,
            "maxvCpus": 2,
            "instanceTypes": [_INSTANCE_TYPE],
            "subnets": subnets,
            "securityGroupIds": [sg],
            "instanceRole": profile_arn,
            "tags": {"sim2real": _TAG},
        },
        tags={"sim2real": _TAG},
    )
    ctx.on_cleanup(lambda: _drop_ce(ctx, bat, ce_name))

    ce = _wait(lambda: _ce(bat, ce_name), _settled, ctx, f"compute environment {ce_name}", 600)
    assert ce is not None, "the EKS compute environment no longer describes after create"
    assert ce.get("containerOrchestrationType") == "EKS", (
        f"containerOrchestrationType was {ce.get('containerOrchestrationType')!r}"
    )
    access = ce["eksConfiguration"].get("accessEntry")
    assert access == {"desiredState": "DISABLED", "status": "INACTIVE"}, (
        f"accessEntry was {access!r}, expected desiredState DISABLED and status INACTIVE"
    )
    entries = _access_entries(eks, cluster_name)
    assert batch_role not in entries, (
        "the cluster holds an access entry for the Batch service-linked role while every "
        "compute environment on it has desiredState DISABLED"
    )

    bat.update_compute_environment(
        computeEnvironment=ce_name, eksConfiguration={"accessEntry": {"desiredState": "ENABLED"}}
    )
    ce = _wait(
        lambda: _ce(bat, ce_name),
        lambda c: c is not None
        and c.get("status") in ("VALID", "INVALID")
        and (c["eksConfiguration"].get("accessEntry") or {}).get("status") == "ACTIVE",
        ctx,
        f"compute environment {ce_name} access entry ACTIVE",
        600,
    )
    access = ce["eksConfiguration"]["accessEntry"]
    assert access == {"desiredState": "ENABLED", "status": "ACTIVE"}, (
        f"accessEntry was {access!r}, expected desiredState ENABLED and status ACTIVE"
    )
    assert ce["eksConfiguration"].get("eksClusterArn") == cluster_arn, (
        "the compute environment names a different cluster than the one it was created on"
    )
    entries = _access_entries(eks, cluster_name)
    assert batch_role in entries, (
        f"the cluster holds {len(entries)} access entries and none for the Batch service-linked role"
    )

    ce = _wait(lambda: _ce(bat, ce_name), _settled, ctx, f"compute environment {ce_name}", 600)
    assert ce is not None and ce.get("status") == "VALID", (
        f"the EKS compute environment settled as "
        f"{None if ce is None else (ce.get('status'), ce.get('statusReason'))!r}"
    )
    images = ce["computeResources"].get("ec2Configuration")
    assert images == [{"imageType": "EKS_AL2023", "imageKubernetesVersion": version}], (
        f"ec2Configuration was {images!r}, expected EKS_AL2023 at the cluster version {version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
