"""capability-role-trust-without-tag-session-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capability-role-trust-without-tag-session-rejected"
GROUP = "capabilities"
SERVICES = ["eks", "iam"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS does not place a control plane (EKS user guide, cluster subnet requirements).
_NO_EKS_ZONE_IDS = {"use1-az3", "usw1-az2", "cac1-az3", "cac1-az4", "usw2-az4"}
_TAG = {"sim2real": "capability-trust"}
_PRINCIPAL = "capabilities.eks.amazonaws.com"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s, cap_s=30.0):
    """Read, then back off from 2 s up to ``cap_s``, until ``done(value)``; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(cap_s, pause * 1.6)


def _budget(ctx, want, reserve=60.0):
    left = ctx.time_left()
    return want if left is None else max(60.0, min(want, left - reserve))


def _role(ctx, iam, name, principal, actions, managed=()):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": actions}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(
            _teardown(
                lambda n=name, p=policy: iam.detach_role_policy(RoleName=n, PolicyArn=p),
                "NoSuchEntity",
            )
        )
    return arn


def _delete_subnet(ec2, subnet_id):
    """A subnet frees once the cluster's network interfaces in it are released."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(30.0, 3.0 * 2**attempt))


def _network(ctx, ec2):
    """A VPC of the check's own with subnets in two zones EKS serves."""
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}]
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        (z["ZoneName"], z["ZoneId"])
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
        if z["ZoneId"] not in _NO_EKS_ZONE_IDS
    )
    assert len(zones) >= 2, f"the Region offers {zones!r}; an EKS cluster needs two zones"
    subnets = []
    for i, (zone, _) in enumerate(zones[:2]):
        sub_spec = [
            {"ResourceType": "subnet", "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
        ]
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.73.{i * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=sub_spec,
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_subnet(ec2, s))
        subnets.append(sid)
    return subnets


def _delete_cluster(eks, name):
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(30.0, 3.0 * 2**attempt))
    _until(lambda: _gone(lambda: eks.describe_cluster(name=name)), bool,
           f"cluster {name} deleted", 1200.0)


def _gone(read):
    """True once ``read()`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_capability(eks, cluster, name):
    try:
        eks.delete_capability(clusterName=cluster, capabilityName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(lambda: _gone(lambda: eks.describe_capability(clusterName=cluster, capabilityName=name)),
           bool, f"capability {name} deleted", 900.0)


def _create_cluster(eks, name, role_arn, subnets):
    """CreateCluster, retrying only while a fresh role is not yet assumable by EKS."""
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={
                    "authenticationMode": "API",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                bootstrapSelfManagedAddons=False,
                tags=dict(_TAG),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(20.0, 2.0 * 2**attempt))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded where a refusal was expected")


def _trust(actions):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": _PRINCIPAL}, "Action": actions}],
    })


# depends:aws-managed-policy:AmazonEKSClusterPolicy — the cluster role's canonical service policy.
@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """CreateCapability refuses a role whose trust policy lets the capabilities principal assume it
    but not tag the session; once the trust adds sts:TagSession the identical request is accepted.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/capability-role.html
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    cluster_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-trcl-"), "eks.amazonaws.com",
                         ["sts:AssumeRole"], managed=[_CLUSTER_POLICY])
    cap_role_name = ctx.unique_name("sim2real-xsvc-trcap-")
    cap_role = _role(ctx, iam, cap_role_name, _PRINCIPAL, ["sts:AssumeRole"])
    subnets = _network(ctx, ec2)

    name = ctx.unique_name("sim2real-xsvc-tr-")
    _create_cluster(eks, name, cluster_role, subnets)
    ctx.on_cleanup(lambda n=name: _delete_cluster(eks, n))
    cluster = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        f"cluster {name} ACTIVE", _budget(ctx, 1200.0),
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}"

    cap_name = ctx.unique_name("sim2real-trust-")
    request = {
        "clusterName": name,
        "capabilityName": cap_name,
        "type": "ACK",
        "roleArn": cap_role,
        "deletePropagationPolicy": "RETAIN",
        "tags": dict(_TAG),
    }
    # Registered first: a create wrongly accepted is still deleted.
    ctx.on_cleanup(lambda: _delete_capability(eks, name, cap_name))
    got = _refusal(lambda: eks.create_capability(**request))
    expected = (
        "InvalidParameterException",
        "The trust policy for the provided role is invalid. The policy must include sts:AssumeRole"
        f" and sts:TagSession actions granting access to the AWS service {_PRINCIPAL}",
    )
    assert got == expected, f"refusal was {got!r}"
    absent = _gone(lambda: eks.describe_capability(clusterName=name, capabilityName=cap_name))
    assert absent, "the refused capability exists"
    listed = []
    for page in eks.get_paginator("list_capabilities").paginate(clusterName=name):
        listed.extend(c["capabilityName"] for c in page["capabilities"])
    assert cap_name not in listed, f"the refused capability is listed among {len(listed)}"

    iam.update_assume_role_policy(
        RoleName=cap_role_name, PolicyDocument=_trust(["sts:AssumeRole", "sts:TagSession"])
    )
    for attempt in range(10):
        try:
            eks.create_capability(**request)
            break
        except ClientError as exc:
            # The widened trust reaches EKS after IAM propagates it; only the graded code waits.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(20.0, 2.0 * 2**attempt))
    cap = _until(
        lambda: eks.describe_capability(clusterName=name, capabilityName=cap_name)["capability"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        f"capability {cap_name} ACTIVE", _budget(ctx, 900.0),
    )
    assert cap["status"] == "ACTIVE", f"capability ended {cap['status']!r}: {cap.get('health')!r}"
    assert cap["roleArn"] == cap_role, f"capability runs as {cap['roleArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
