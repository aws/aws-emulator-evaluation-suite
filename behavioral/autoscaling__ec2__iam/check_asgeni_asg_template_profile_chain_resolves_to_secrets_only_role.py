"""asgeni-asg-template-profile-chain-resolves-to-secrets-only-role."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "asgeni-asg-template-profile-chain-resolves-to-secrets-only-role"
GROUP = "derivation"
SERVICES = ["autoscaling", "ec2", "iam"]


@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """From the group name alone, group -> template -> profile -> role -> actions resolves to a secrets-only role.

    The chain re-resolves live: publishing a new launch-template version repoints `$Latest` to a different role without touching the group, and the same four-hop read follows it.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.94.0.0/16")
    sub = _subnet(ctx, net, 1)
    role1 = _role(ctx)
    prof1 = _profile(ctx, role1)
    lt = _launch_template(ctx, {"ImageId": _AL2023, "InstanceType": "t3.micro",
                                "IamInstanceProfile": {"Arn": prof1["arn"]},
                                "MetadataOptions": {"HttpTokens": "required"}})
    name = _create_asg(ctx, AutoScalingGroupName=ctx.unique_name("sim2real-asgeni-asg-"),
                       MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=sub,
                       LaunchTemplate={"LaunchTemplateId": lt["id"], "Version": "$Latest"},
                       Tags=[{"Key": "sim2real", "Value": CHECK}])

    group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(group) == 1, f"describing {name!r} returned {group!r}"
    lt_id = group[0]["LaunchTemplate"]["LaunchTemplateId"]
    assert lt_id == lt["id"], f"hop 1: the group names template {lt_id!r}, expected {lt['id']!r}"
    _assert_chain(ctx, lt_id, role1, when="before any remediation")

    # A troubleshooter's fix: publish a new template version naming a different role, the group
    # itself untouched. The chain's $Latest hop must follow the new version, not the one effective
    # when the group was created.
    role2 = _role(ctx)
    prof2 = _profile(ctx, role2)
    ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="$Latest",
        LaunchTemplateData={"IamInstanceProfile": {"Arn": prof2["arn"]}})

    group2 = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    lt_id2 = group2[0]["LaunchTemplate"]["LaunchTemplateId"]
    assert lt_id2 == lt_id, (
        f"publishing a new template version changed the group's own template id to {lt_id2!r}, "
        f"expected {lt_id!r} unchanged -- the group was never touched"
    )
    _assert_chain(ctx, lt_id, role2, when="after publishing a new $Latest version")


def _assert_chain(ctx, lt_id: str, role: str, *, when: str) -> None:
    """Follow template -> profile -> role -> actions from `lt_id`'s $Latest; assert it ends in `role`."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    data = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["$Latest"])["LaunchTemplateVersions"][0]["LaunchTemplateData"]
    arn = data["IamInstanceProfile"]["Arn"]
    got = iam.get_instance_profile(InstanceProfileName=arn.rsplit("/", 1)[-1])["InstanceProfile"]
    roles = [r["RoleName"] for r in got["Roles"]]
    assert roles == [role], f"hop 2+3 {when}: $Latest's profile holds {roles!r}, expected [{role!r}]"
    names = iam.list_role_policies(RoleName=roles[0])["PolicyNames"]
    assert names == ["secrets-read"], f"hop 4 {when}: inline policies {names!r}"
    actions = sorted(a for n in names for s in iam.get_role_policy(
        RoleName=roles[0], PolicyName=n)["PolicyDocument"]["Statement"] for a in s["Action"])
    assert actions == ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"], (
        f"the chain ends in actions {actions!r} {when}"
    )
    assert iam.list_attached_role_policies(RoleName=roles[0])["AttachedPolicies"] == [], (
        f"the chain's role has a managed policy attached {when}"
    )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; a resource the happy path already deleted answers not-found, not a leak.

    Everything else raises, so the runner records the failed delete in `cleanup_detail` instead of
    a check that passes while leaking.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise RuntimeError(f"teardown step failed: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"teardown step failed: {type(exc).__name__}: {exc}") from exc


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


_SECRETS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"],
                   "Resource": "*"}],
}


def _trust(principal: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _role(ctx, *, principal=None, inline=None, policy_name="secrets-read") -> str:
    """A role (EC2 trust by default) with one inline policy; teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(
        principal or {"Service": "ec2.amazonaws.com"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    if inline is not False:
        iam.put_role_policy(RoleName=name, PolicyName=policy_name,
                            PolicyDocument=json.dumps(inline or _SECRETS_ONLY))
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_name)))
    return name


def _profile(ctx, role: str | None) -> dict:
    """An instance profile holding `role` (or none); teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-prof-")
    prof = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=role)))
    return {"name": name, "arn": prof["Arn"]}


_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]

#: How long a fresh instance profile may stay invisible to Auto Scaling's launch-template
#: validation, in seconds. CreateAutoScalingGroup refuses a template whose profile ARN it cannot yet
#: resolve with the same ValidationError a truly absent profile gets, so it is retried by message.
_PROFILE_VISIBLE_DEADLINE_S = 120


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asgeni-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data,
                                    TagSpecifications=_spec(ctx, "launch-template"))["LaunchTemplate"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_launch_template(LaunchTemplateName=name)))
    return {"name": name, "id": lt["LaunchTemplateId"]}


def _asg_gone(ctx, name: str) -> bool:
    asg = ctx.client("autoscaling")
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return False
    live = ctx.client("ec2").describe_instances(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES}])["Reservations"]
    return not live


def _delete_asg(ctx, name: str) -> None:
    """ForceDelete, then wait until neither Auto Scaling nor EC2 sees anything of the group.

    Waiting matters: a terminating instance's ENI blocks the subnet and group deletes registered
    before this one.
    """
    from botocore.exceptions import ClientError

    try:
        ctx.client("autoscaling").delete_auto_scaling_group(AutoScalingGroupName=name,
                                                            ForceDelete=True)
    except ClientError as exc:
        if "not found" not in str(exc):
            raise RuntimeError(f"could not delete group {name}: {exc}") from exc
        return
    try:
        _poll(lambda: _asg_gone(ctx, name), bool, timeout_s=600.0, interval_s=10.0,
              description=f"group {name} and its instances gone")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _create_asg(ctx, **kwargs) -> str:
    """CreateAutoScalingGroup, retrying ONLY the fresh-profile refusal, delete registered first."""
    from botocore.exceptions import ClientError

    name = kwargs["AutoScalingGroupName"]
    ctx.on_cleanup(lambda: _delete_asg(ctx, name))
    deadline = time.monotonic() + _PROFILE_VISIBLE_DEADLINE_S
    while True:
        try:
            ctx.client("autoscaling").create_auto_scaling_group(**kwargs)
            return name
        except ClientError as exc:
            if "Invalid IAM Instance Profile" not in str(exc) or time.monotonic() > deadline:
                raise
        time.sleep(3.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
