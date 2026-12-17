"""create-project-vpc-config-naming-a-security-group-of-another-vpc-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-project-vpc-config-naming-a-security-group-of-another-vpc-rejected"
GROUP = "vpc-config"
SERVICES = ["codebuild", "ec2"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_SPEC = json.dumps({"version": "0.2", "phases": {"build": {"commands": ["echo vpc-config"]}}})
_TAG = "codebuild__ec2"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _network(ctx, ec2, cidr: str) -> tuple[str, str]:
    """A tagged VPC with one subnet; returns (vpc_id, subnet_id)."""
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": _TAG},
                                             {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vpc-")}]}]
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    sub_spec = [{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": _TAG}]}]
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, TagSpecifications=sub_spec)[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id


def _role(ctx, iam) -> str:
    """A CodeBuild service role allowed the EC2 reads that VPC configuration needs."""
    name = ctx.unique_name("sim2real-xsvc-cbvpc-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups",
                   "ec2:DescribeDhcpOptions", "ec2:DescribeNetworkInterfaces"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="vpc-reads", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="vpc-reads"),
                             "NoSuchEntity"))
    return arn


def _create(cb, name: str, role_arn: str, vpc: dict) -> dict:
    return cb.create_project(
        name=name,
        source={"type": "NO_SOURCE", "buildspec": _SPEC},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL"},
        serviceRole=role_arn,
        vpcConfig=vpc,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": _TAG}],
    )["project"]


def _create_once_role_is_usable(ctx, cb, name: str, role_arn: str, vpc: dict) -> dict:
    """CreateProject for a valid config, retrying only while the new role propagates."""
    last = None
    for attempt in range(10):
        try:
            return _create(cb, name, role_arn, vpc)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"CreateProject with a valid vpcConfig never succeeded: {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject refuses a vpcConfig whose security group belongs to a different VPC than
    vpcId, and creates no project; the same request naming the VPC's own group is accepted.
    """
    cb = ctx.client("codebuild")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role_arn = _role(ctx, iam)
    vpc_a, subnet_a = _network(ctx, ec2, "10.64.0.0/24")
    vpc_b, _subnet_b = _network(ctx, ec2, "10.65.0.0/24")
    groups = {}
    for label, vpc in (("own", vpc_a), ("foreign", vpc_b)):
        sg_spec = [{"ResourceType": "security-group",
                    "Tags": [{"Key": "sim2real", "Value": _TAG}]}]
        gid = ec2.create_security_group(GroupName=ctx.unique_name(f"sim2real-xsvc-cbsg-{label}-"),
                                        Description="sim2real codebuild vpc config", VpcId=vpc,
                                        TagSpecifications=sg_spec)["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups[label] = gid

    good_name = ctx.unique_name("sim2real-xsvc-cbsg-ok-")[:150]
    good_vpc = {"vpcId": vpc_a, "subnets": [subnet_a], "securityGroupIds": [groups["own"]]}
    created = _create_once_role_is_usable(ctx, cb, good_name, role_arn, good_vpc)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=good_name), "ResourceNotFoundException"))
    assert created["vpcConfig"] == good_vpc, (
        f"CreateProject echoed vpcConfig {created.get('vpcConfig')!r}, expected {good_vpc!r}"
    )

    bad_name = ctx.unique_name("sim2real-xsvc-cbsg-bad-")[:150]
    bad_vpc = dict(good_vpc, securityGroupIds=[groups["foreign"]])
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=bad_name), "ResourceNotFoundException"))
    got = _error(lambda: _create(cb, bad_name, role_arn, bad_vpc))
    assert got == (
        "InvalidInputException",
        "Invalid vpc config: vpc ID doesn't match vpc for the security groups",
    ), f"CreateProject naming a security group of another VPC answered {got!r}"

    found = cb.batch_get_projects(names=[bad_name, good_name])
    assert found["projectsNotFound"] == [bad_name], (
        f"BatchGetProjects projectsNotFound {found['projectsNotFound']!r}, expected only the "
        f"refused project"
    )
    names = [p["name"] for p in found["projects"]]
    assert names == [good_name], f"BatchGetProjects returned projects {names!r}"

    # The refused request with only its security group corrected now succeeds.
    fixed = _create(cb, bad_name, role_arn, good_vpc)
    assert fixed["vpcConfig"]["securityGroupIds"] == [groups["own"]], (
        f"the corrected request echoed security groups "
        f"{fixed['vpcConfig'].get('securityGroupIds')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
