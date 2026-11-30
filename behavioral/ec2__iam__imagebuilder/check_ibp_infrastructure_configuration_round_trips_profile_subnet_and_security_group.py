"""ibp-infrastructure-configuration-round-trips-profile-subnet-and-security-group."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-infrastructure-configuration-round-trips-profile-subnet-and-security-group"
GROUP = "infrastructure-round-trip"
SERVICES = ['ec2', 'iam', 'imagebuilder']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetInfrastructureConfiguration returns the instance type, profile NAME, subnet, security
    group and terminateInstanceOnFailure as given, undeclared fields stay absent, and the references
    still resolve in IAM (one EC2-trusting role) and EC2 (the group sits in the VPC).
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    net = _network(ctx)
    profile = _profile(ctx)
    name = ctx.unique_name("sim2real-ibp-")
    arn = _infra(ctx, profile, net, name=name)
    got = ib.get_infrastructure_configuration(
        infrastructureConfigurationArn=arn)["infrastructureConfiguration"]
    want = {"name": name, "instanceTypes": ["t3.medium"], "instanceProfileName": profile,
            "subnetId": net["subnet"], "securityGroupIds": [net["sg"]],
            "terminateInstanceOnFailure": True}
    assert {k: got.get(k) for k in want} == want, (
        f"stored {({k: got.get(k) for k in want})!r}, expected {want!r}")
    for absent in ("keyPair", "logging", "snsTopicArn", "instanceMetadataOptions"):
        assert absent not in got, f"undeclared {absent!r} present: {got[absent]!r}"
    roles = iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]
    assert [r["RoleName"] for r in roles] == [profile], f"profile holds {roles!r}"
    principals = [s["Principal"]["Service"] for s in roles[0]["AssumeRolePolicyDocument"][
        "Statement"]]
    assert principals == ["ec2.amazonaws.com"], f"role trusts {principals!r}"
    sg = ctx.client("ec2").describe_security_groups(GroupIds=[net["sg"]])["SecurityGroups"][0]
    assert sg["VpcId"] == net["vpc"], f"security group sits in {sg['VpcId']!r}"

def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine, anything else is printed as a leak."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise RuntimeError(f"{exc}") from exc


def _network(ctx) -> dict:
    """A private VPC + subnet + security group. Teardown first waits for the VPC to hold no ENI:
    a terminated build instance keeps its ENI a while, and delete_subnet fails until then."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.81.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.81.1.0/24",
                               AvailabilityZone=az, TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_subnet(SubnetId=subnet)))
    sg = ec2.create_security_group(VpcId=vpc, GroupName=ctx.unique_name("sim2real-ibp-"),
                                   Description="image builder build",
                                   TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["GroupId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_security_group(GroupId=sg)))
    ctx.on_cleanup(lambda: _drain_vpc(ctx, vpc))
    return {"vpc": vpc, "subnet": subnet, "sg": sg}


def _drain_vpc(ctx, vpc: str) -> None:
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 420.0
    while True:
        live = [i["InstanceId"] for r in ec2.describe_instances(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Reservations"]
            for i in r["Instances"] if i["State"]["Name"] != "terminated"]
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]
        if not live and not enis:
            return
        if live:
            # The VPC is this check's own private one, so any live instance in it is a build
            # instance this check started; a cancel does not always reap it (measured).
            _quiet_ec2(lambda: ec2.terminate_instances(InstanceIds=live))
        if time.monotonic() >= deadline:
            raise RuntimeError(f"VPC {vpc} still holds {live!r} and {len(enis)} ENIs")
        time.sleep(10.0)


def _quiet_ec2(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{exc}") from exc


_POLICIES = ("EC2InstanceProfileForImageBuilder", "AmazonSSMManagedInstanceCore")


def _profile(ctx, *, with_role=True) -> str:
    """An EC2-trusting role with the Image Builder managed policies, in an instance profile of
    the same name. With with_role=False the profile is created EMPTY."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ibp-")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    for pol in _POLICIES:
        ctx.on_cleanup(lambda p=pol: _quiet(lambda: iam.detach_role_policy(
            RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{p}")))
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{pol}")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.create_instance_profile(InstanceProfileName=name)
    if with_role:
        _add_role(ctx, name)
    return name


def _add_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)


def _infra(ctx, profile: str, net: dict, name=None, **kw) -> str:
    """create_infrastructure_configuration, retrying only the fresh-profile visibility transient:
    a just-created profile is refused "The provided instance profile does not exist" for ~11 s."""
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    args = dict(name=name, instanceTypes=["t3.medium"], instanceProfileName=profile,
                subnetId=net["subnet"], securityGroupIds=[net["sg"]],
                terminateInstanceOnFailure=True, tags={"sim2real:managed": "true"})
    args.update(kw)
    deadline = time.monotonic() + 180.0
    while True:
        try:
            arn = ib.create_infrastructure_configuration(**args)["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "instance profile does not exist" not in msg or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_infrastructure_configuration(
        infrastructureConfigurationArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
