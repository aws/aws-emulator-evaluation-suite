"""nodegroup-launch-template-naming-an-instance-profile-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodegroup-launch-template-naming-an-instance-profile-rejected"
GROUP = "validation"
SERVICES = ["ec2", "eks"]

_CLUSTER_ROLE_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_WORKER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy")
def run(ctx) -> None:
    """CreateNodegroup refuses an EC2 launch template version that names an IAM instance profile,
    since the node role supplies it, and accepts the same template's version without one.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    subnet_ids = _vpc_with_two_subnets(ctx, ec2)
    control_role = _service_role(ctx, iam, "eks.amazonaws.com", _CLUSTER_ROLE_POLICY)
    worker_role = _service_role(ctx, iam, "ec2.amazonaws.com", _WORKER_POLICY)
    profile_arn = _profile_for(ctx, iam, worker_role.rsplit("/", 1)[-1])

    template_name = ctx.unique_name("sim2real-ltprof-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"IamInstanceProfile": {"Arn": profile_arn},
                            "MetadataOptions": {"HttpTokens": "required"}},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _drop_template(ec2, template_id))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"
    clean = ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        LaunchTemplateData={"MetadataOptions": {"HttpTokens": "required"}},
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert clean == 2, f"the second version of a new template is numbered {clean!r}, not 2"

    cluster = ctx.unique_name("sim2real-ltprof-c-")
    ctx.on_cleanup(lambda: _delete_and_wait(lambda: eks.delete_cluster(name=cluster),
                                            lambda: eks.describe_cluster(name=cluster)))
    eks.create_cluster(name=cluster, roleArn=control_role,
                       resourcesVpcConfig={"subnetIds": subnet_ids}, tags={"sim2real": CHECK})
    state = _until(lambda: eks.describe_cluster(name=cluster)["cluster"]["status"],
                   lambda s: s != "CREATING", ctx, "the cluster to finish creating")
    assert state == "ACTIVE", f"the cluster finished creating as {state!r}"

    group = ctx.unique_name("sim2real-ltprof-ng-")
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: eks.delete_nodegroup(clusterName=cluster, nodegroupName=group),
        lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)))

    def create(version: str):
        return eks.create_nodegroup(
            clusterName=cluster, nodegroupName=group, nodeRole=worker_role, subnets=subnet_ids,
            scalingConfig={"minSize": 0, "maxSize": 1, "desiredSize": 0},
            amiType="AL2023_x86_64_STANDARD", instanceTypes=["t3.small"],
            launchTemplate={"id": template_id, "version": version}, tags={"sim2real": CHECK})

    code, message = _refusal(lambda: create("1"))
    assert code == "InvalidParameterException", f"the refusal's code was {code!r}"
    assert message == (
        f"Launch template {template_name} should not specify an instance profile. The noderole in "
        "your request will be used to construct an instance profile."
    ), f"the refusal's message was {message!r}"
    listed = eks.list_nodegroups(clusterName=cluster)["nodegroups"]
    assert group not in listed, f"the refused group still lists: {listed!r}"

    accepted = create("2")["nodegroup"]
    assert accepted["launchTemplate"] == {"name": template_name, "version": "2", "id": template_id}, (
        f"the accepted group names launch template {accepted['launchTemplate']!r}")
    final = _until(lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group)
                   ["nodegroup"], lambda n: n["status"] != "CREATING", ctx,
                   "the node group to finish creating")
    assert final["status"] == "ACTIVE", f"the accepted group ended {final['status']!r}"
    _delete_and_wait(lambda: eks.delete_nodegroup(clusterName=cluster, nodegroupName=group),
                     lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=group))
    _delete_and_wait(lambda: eks.delete_cluster(name=cluster),
                     lambda: eks.describe_cluster(name=cluster))


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal; an acceptance raises, naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {result!r}")


def _until(read, finished, ctx, what: str):
    """Poll read() until finished(value), backing off 2 s to 30 s within the time left."""
    left = ctx.time_left()
    span = 1500.0 if left is None else max(5.0, min(1500.0, left - 120.0))
    stop = time.monotonic() + span
    delay = 2.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"waited {span:.0f}s for {what}; last saw {value!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 2)


def _delete_and_wait(delete, describe, budget_s: float = 900.0) -> None:
    """Issue delete(), then poll describe() until EKS answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"the resource still describes {budget_s:.0f}s after its delete")
        time.sleep(delay)
        delay = min(30.0, delay * 2)


def _drop_template(ec2, template_id: str) -> None:
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


def _vpc_with_two_subnets(ctx, ec2) -> list[str]:
    """Two subnets, in distinct zones, of a VPC this check creates."""
    marks = [{"Key": "sim2real", "Value": CHECK},
             {"Key": "Name", "Value": ctx.unique_name("sim2real-ltprof-vpc-")}]
    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retire(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zone_ids = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zone_ids) >= 2, f"the Region lists fewer than two zones: {zone_ids!r}"
    made = []
    for cidr, zone in zip(("10.72.0.0/20", "10.72.16.0/20"), zone_ids):
        subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZoneId=zone,
                                   TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                                   )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda subnet=subnet: _retire(
            lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
        made.append(subnet)
    return made


def _retire(delete, missing: str) -> None:
    """Delete, waiting with backoff while the cluster's interfaces still hold the network."""
    delay = 2.0
    for _ in range(12):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(delay)
        delay = min(60.0, delay * 1.6)
    delete()


def _service_role(ctx, iam, service: str, policy_arn: str) -> str:
    """A role trusting one service principal, with one managed policy attached."""
    role = ctx.unique_name("sim2real-ltprof-r-")
    doc = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=doc,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_role(RoleName=role)))
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: _iam_undo(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn)))
    return arn


def _profile_for(ctx, iam, role: str) -> str:
    """An instance profile of the check's own holding ``role``."""
    name = ctx.unique_name("sim2real-ltprof-p-")
    arn = iam.create_instance_profile(InstanceProfileName=name,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}],
                                      )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
    ctx.on_cleanup(lambda: _iam_undo(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role)))
    return arn


def _iam_undo(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
