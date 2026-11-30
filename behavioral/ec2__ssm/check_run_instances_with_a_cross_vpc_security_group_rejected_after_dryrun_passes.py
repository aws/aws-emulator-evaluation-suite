"""run-instances-with-a-cross-vpc-security-group-rejected-after-dryrun-passes."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "run-instances-with-a-cross-vpc-security-group-rejected-after-dryrun-passes"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances with a security group from another VPC is rejected InvalidParameter and creates
    no instance, but DryRun does not catch it: the same broken request reports DryRunOperation, the
    same signal a valid launch gives.
    """
    ec2 = ctx.client("ec2")
    ami = _al2023_ami(ctx)

    own_vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=own_vpc))

    az = _usable_az(ec2, "t3.micro")
    subnet = ec2.create_subnet(
        VpcId=own_vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_subnet(SubnetId=subnet))

    own_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-ownsg-"),
        Description="sim2real reference-architectures same-vpc control group", VpcId=own_vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=own_sg))

    # The foreign group is the run's network's default group: another VPC, never changed here.
    foreign_sg = ctx.network().security_group_id
    assert foreign_sg != own_sg, (
        f"the two groups must be distinct for the claim to mean anything; both were {own_sg!r}"
    )

    launch = dict(ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet)
    _DRYRUN_MSG = "Request would have succeeded, but DryRun flag is set."

    # DryRun on the CORRECT combination: the documented dry-run success signal.
    ok = _error(lambda: ec2.run_instances(SecurityGroupIds=[own_sg], DryRun=True, **launch))
    assert ok.response["Error"]["Code"] == "DryRunOperation", (
        f"a dry run of a valid launch reports DryRunOperation; got {ok.response['Error']['Code']!r}"
    )
    assert ok.response["Error"]["Message"] == _DRYRUN_MSG, (
        f"unexpected DryRunOperation message: {ok.response['Error']['Message']!r}"
    )

    # DryRun on the BROKEN combination: measured against real AWS, it still reports success.
    dry = _error(lambda: ec2.run_instances(SecurityGroupIds=[foreign_sg], DryRun=True, **launch))
    assert dry.response["Error"]["Code"] == "DryRunOperation", (
        f"DryRun does not validate that the security group and the subnet share a VPC, so the "
        f"broken request also reports DryRunOperation; got {dry.response['Error']['Code']!r}"
    )
    assert dry.response["Error"]["Message"] == _DRYRUN_MSG, (
        f"the broken request's DryRunOperation must carry the same message as the valid one's, "
        f"got {dry.response['Error']['Message']!r}"
    )

    # The real call is where the one broken thing is caught, and nothing is created.
    before = _instances_in(ec2, subnet)
    assert before == [], f"the subnet must start empty for the effect-absent claim; got {before!r}"
    exc = _error(lambda: ec2.run_instances(SecurityGroupIds=[foreign_sg], DryRun=False, **launch))
    assert exc.response["Error"]["Code"] == "InvalidParameter", (
        f"launching into a subnet with a security group from another VPC is rejected "
        f"InvalidParameter; got {exc.response['Error']['Code']!r}"
    )
    expected_msg = f"Security group {foreign_sg} and subnet {subnet} belong to different networks."
    assert exc.response["Error"]["Message"] == expected_msg, (
        f"expected {expected_msg!r}, got {exc.response['Error']['Message']!r}"
    )
    after = _instances_in(ec2, subnet)
    assert after == [], (
        f"the rejected launch must create no instance; the subnet now holds {after!r}"
    )


def _error(fn):
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _usable_az(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _al2023_ami(ctx) -> str:
    """The current Amazon Linux 2023 image, read from the public SSM parameter the CDK stack's
    `MachineImage.latestAmazonLinux2023()` resolves through — so no AMI id is pinned in the check."""
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _instances_in(ec2, subnet_id: str) -> list[str]:
    out: list[str] = []
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "subnet-id", "Values": [subnet_id]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping",
                                                       "stopped", "shutting-down"]}]):
        out.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
