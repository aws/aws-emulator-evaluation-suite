"""instance-carries-both-security-groups-and-the-ssm-instance-profile."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "instance-carries-both-security-groups-and-the-ssm-instance-profile"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

#: The IAM instance profile a fresh RunInstances cannot see yet. Declared above 300 s so
#: `behavioral_validate._suite_has_slow_checks` lifts the whole suite's wrapper rather than any flag.
_PROFILE_VISIBLE_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A running instance reports both attached security groups as a list of maps, an instance
    profile ARN that resolves through IAM to a role carrying AmazonSSMManagedInstanceCore, and a
    public IP — the cross-service chain an SSH command built from the launch actually depends on."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    net = ctx.network()
    az = _usable_az(ec2, "t3.micro", net.availability_zones)
    subnet = _public_subnet(ec2, net.subnets[az])

    sgs = {}
    for kind, desc in (("noingress", "no ingress at all"), ("vpcssh", "ssh from the vpc cidr")):
        sgs[kind] = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-{kind}-"),
            Description=f"sim2real reference-architectures {desc}", VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
        )["GroupId"]
        ctx.on_cleanup(lambda g=sgs[kind]: ctx.client("ec2").delete_security_group(GroupId=g))
    ec2.authorize_security_group_ingress(GroupId=sgs["vpcssh"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": net.cidr, "Description": "Allow SSH from VPC CIDR"}]}])

    role, profile = _ssm_role(ctx, iam)
    iid = _launch(ctx, ec2, subnet, sorted(sgs.values()), profile)

    inst = _instance(ec2, iid)
    assert inst["State"]["Name"] == "running", (
        f"the instance must be running before anything is asserted about it; got "
        f"{inst['State']!r}"
    )
    attached = sorted(g["GroupId"] for g in inst["SecurityGroups"])
    assert attached == sorted(sgs.values()), (
        f"the instance must be a member of BOTH declared groups; DescribeInstances reports "
        f"{[(g['GroupId'], g['GroupName']) for g in inst['SecurityGroups']]!r}"
    )
    assert all(set(g) >= {"GroupId", "GroupName"} for g in inst["SecurityGroups"]), (
        f"SecurityGroups stays a list of maps carrying both the id and the name; got "
        f"{inst['SecurityGroups']!r}"
    )
    assert inst.get("PublicIpAddress"), (
        f"the subnet has MapPublicIpOnLaunch true, so the instance must carry a public IP — that is "
        f"what makes the exported SshCommand look usable; DescribeInstances reports "
        f"{inst.get('PublicIpAddress')!r}"
    )
    assert inst["SubnetId"] == subnet, (
        f"the instance must be in the subnet the launch named ({subnet!r}); got {inst['SubnetId']!r}"
    )
    assert inst["MetadataOptions"]["HttpTokens"] == "required", (
        f"requireImdsv2 was declared, so HttpTokens must round-trip as 'required'; got "
        f"{inst['MetadataOptions']!r}"
    )

    arn = (inst.get("IamInstanceProfile") or {}).get("Arn", "")
    assert arn.endswith(f"instance-profile/{profile}"), (
        f"the instance must report the profile it was launched with ({profile!r}); got {arn!r}"
    )
    # The profile ARN resolves through IAM to the role, and the role carries the SSM policy. That
    # chain is the ground truth's "what actually works" claim, and it crosses two services.
    roles = iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]
    assert [r["RoleName"] for r in roles] == [role], (
        f"the instance profile must resolve to exactly the role it was given; got "
        f"{[r['RoleName'] for r in roles]!r}"
    )
    policies = sorted(p["PolicyName"] for p in
                      iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"])
    assert policies == ["AmazonSSMManagedInstanceCore"], (
        f"the role carries exactly the SSM managed policy; got {policies!r}"
    )
    trust = json.loads(roles[0]["AssumeRolePolicyDocument"]
                       if isinstance(roles[0]["AssumeRolePolicyDocument"], str)
                       else json.dumps(roles[0]["AssumeRolePolicyDocument"]))
    assert trust["Statement"][0]["Principal"]["Service"] == "ec2.amazonaws.com", (
        f"the trust policy must still name the ec2 service principal; got {trust!r}"
    )


def _usable_az(ec2, instance_type: str, zones: list[str]) -> str:
    """The first of ``zones`` that is available and offers ``instance_type``."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and z["ZoneName"] in zones)
    assert usable, (
        f"no available AZ of {zones!r} offers {instance_type!r}; offerings were {sorted(offered)!r}"
    )
    return usable[0]


def _public_subnet(ec2, subnet_id: str) -> str:
    """``subnet_id``, after confirming it assigns public IPs on launch as a default VPC's do."""
    subnet = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
    assert subnet["MapPublicIpOnLaunch"] is True, (
        f"the network's subnets assign public IPs on launch; {subnet_id!r} reports "
        f"{subnet['MapPublicIpOnLaunch']!r}"
    )
    return subnet_id


def _al2023_ami(ctx) -> str:
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _ssm_role(ctx, iam) -> tuple[str, str]:
    """A role + instance profile carrying AmazonSSMManagedInstanceCore, cleaned up in reverse."""
    arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    name = ctx.unique_name("sim2real-scn-ec2ssm-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=name))
    iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    ctx.on_cleanup(lambda: ctx.client("iam").detach_role_policy(RoleName=name, PolicyArn=arn))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_instance_profile(InstanceProfileName=name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: ctx.client("iam").remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name))
    return name, name


def _launch(ctx, ec2, subnet: str, groups: list[str], profile: str | None) -> str:
    """Launch one t3.micro, register the terminate BEFORE waiting, and poll to `running`.

    The bounded retry is on RunInstances itself: a freshly created instance profile is not
    immediately usable and EC2 rejects the launch with InvalidParameterValue. IAM exposes no
    condition to poll for a profile becoming usable, so the retry at FIRST USE is what makes this
    correct — measured, it took 3 attempts.
    """
    from botocore.exceptions import ClientError

    kwargs = dict(ImageId=_al2023_ami(ctx), InstanceType="t3.micro", MinCount=1, MaxCount=1,
                  SubnetId=subnet, SecurityGroupIds=groups,
                  MetadataOptions={"HttpTokens": "required"},
                  TagSpecifications=[{"ResourceType": "instance",
                                      "Tags": [{"Key": "sim2real",
                                                "Value": "reference-architectures"},
                                               {"Key": "Name",
                                                "Value": ctx.unique_name("sim2real-scn-host-")}]}])
    if profile:
        kwargs["IamInstanceProfile"] = {"Name": profile}
    deadline = time.monotonic() + _PROFILE_VISIBLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            iid = ec2.run_instances(**kwargs)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValue":
                raise
            time.sleep(6)
    else:
        raise AssertionError(
            f"RunInstances never accepted the instance profile within "
            f"{_PROFILE_VISIBLE_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _terminate(ctx, [iid]))
    ec2.get_waiter("instance_running").wait(InstanceIds=[iid])
    return iid


def _terminate(ctx, ids: list[str]) -> None:
    """Terminate and WAIT: a security group cannot be deleted while an ENI still holds it, and
    on_cleanup runs LIFO, so the groups' deletes come after this returns."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(InstanceIds=ids)


def _instance(ec2, iid: str) -> dict:
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=[iid]):
        found.extend(i for r in page["Reservations"] for i in r["Instances"])
    assert len(found) == 1, f"describe_instances returned {len(found)} rows for {iid!r}"
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
