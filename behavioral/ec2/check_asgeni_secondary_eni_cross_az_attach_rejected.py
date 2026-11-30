"""asgeni-secondary-eni-cross-az-attach-rejected."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "asgeni-secondary-eni-cross-az-attach-rejected"
GROUP = "attachment"
SERVICES = ["ec2"]

#: One t3.micro reaching running, and terminating, in seconds.
_INSTANCE_DEADLINE_S = 420


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary interface attaches at device index 1 in the instance's zone, and one from another
    zone is refused with InvalidParameterCombination, leaving the instance at device indexes [0, 1].
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.96.0.0/16")
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    other_az = next(z for z in zones if z != net["az"])
    home = _subnet(ctx, net, 1)
    sg = _sg(ctx, net)
    away = ec2.create_subnet(VpcId=net["vpc"], CidrBlock="10.96.2.0/24", AvailabilityZone=other_az,
                             TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=away)))

    iid = ec2.run_instances(
        ImageId=_AL2023, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=home,
        SecurityGroupIds=[sg], MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=_spec(ctx, "instance") + _spec(ctx, "volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, iid))
    _poll(lambda: _state(ctx, iid), lambda s: s == "running",
          timeout_s=float(_INSTANCE_DEADLINE_S), interval_s=5.0, description=f"{iid} running")

    def eni(subnet):
        e = ec2.create_network_interface(SubnetId=subnet, Groups=[sg],
                                         TagSpecifications=_spec(ctx, "network-interface"))
        eid = e["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_network_interface(NetworkInterfaceId=eid)))
        return eid

    near, far = eni(home), eni(away)

    # Positive control: the same-zone interface attaches as device 1.
    att = ec2.attach_network_interface(NetworkInterfaceId=near, InstanceId=iid, DeviceIndex=1)
    ctx.on_cleanup(lambda: _detach(ctx, att["AttachmentId"], near))
    got = _poll(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[near])[
        "NetworkInterfaces"][0], lambda e: (e.get("Attachment") or {}).get("Status") == "attached",
        timeout_s=120.0, interval_s=3.0, description=f"{near} attached")
    assert (got["Attachment"]["InstanceId"], got["Attachment"]["DeviceIndex"], got["Status"]) == (
        iid, 1, "in-use"), f"the same-zone attach reads back {got['Attachment']!r} / {got['Status']!r}"

    err = _error(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=far, InstanceId=iid, DeviceIndex=2))
    want = ("InvalidParameterCombination",
            "You may not attach a network interface to an instance if they are not in the same "
            "availability zone")
    assert err == want, (
        f"attaching {far!r} (zone {other_az}) to {iid!r} (zone {net['az']}) answered {err!r}, "
        f"expected {want!r}"
    )
    far_now = ec2.describe_network_interfaces(NetworkInterfaceIds=[far])["NetworkInterfaces"][0]
    assert (far_now["Status"], "Attachment" in far_now) == ("available", False), (
        f"the refused interface reads {far_now['Status']!r} with attachment "
        f"{far_now.get('Attachment')!r}"
    )
    indexes = sorted(n["Attachment"]["DeviceIndex"] for n in _instance(ctx, iid)["NetworkInterfaces"])
    assert indexes == [0, 1], f"{iid} lists interfaces at device indexes {indexes!r}, expected [0, 1]"


def _instance(ctx, iid: str) -> dict:
    return ctx.client("ec2").describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _state(ctx, iid: str) -> str:
    """The instance state, or "unlisted" while a fresh RunInstances id is not yet describable.

    DescribeInstances is eventually consistent: right after RunInstances it can answer
    InvalidInstanceID.NotFound for the id it just returned.
    """
    from botocore.exceptions import ClientError

    try:
        return _instance(ctx, iid)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "unlisted"
        raise


def _detach(ctx, attachment: str, eni: str) -> None:
    """Detach and wait for the interface to come back available, so its delete can run."""
    ec2 = ctx.client("ec2")
    _quiet(lambda: ec2.detach_network_interface(AttachmentId=attachment, Force=True))
    try:
        _poll(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])[
            "NetworkInterfaces"][0]["Status"], lambda s: s == "available",
            timeout_s=180.0, interval_s=5.0, description=f"{eni} detached")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{exc}") from exc


def _terminate(ctx, iid: str) -> None:
    """Terminate and wait, so the subnet and group deletes registered before it can succeed."""
    ec2 = ctx.client("ec2")
    _quiet(lambda: ec2.terminate_instances(InstanceIds=[iid]))
    try:
        _poll(lambda: _state(ctx, iid), lambda s: s == "terminated",
              timeout_s=float(_INSTANCE_DEADLINE_S), interval_s=5.0,
              description=f"{iid} terminated")
        _poll(lambda: [e for e in _vpc_enis_of(ctx, iid)], lambda e: e == [], timeout_s=180.0,
              interval_s=5.0, description=f"{iid}'s primary interface released")
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidInstanceID.NotFound",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{exc}") from exc


def _vpc_enis_of(ctx, iid: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "attachment.instance-id", "Values": [iid]}])
    return [e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"]]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return that result, raising on timeout."""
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises. Raises when the call SUCCEEDS: AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time, so leftovers can be found by tag."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; report, never raise, so the next step still runs.

    A resource the check already deleted on its happy path answers not-found here; that is not a
    leak and is not reported as one.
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
            ctx.client("autoscaling").create_auto_scaling_group(**kwargs, VPCZoneIdentifier=",".join(ctx.network().subnet_ids))
            return name
        except ClientError as exc:
            if "Invalid IAM Instance Profile" not in str(exc) or time.monotonic() > deadline:
                raise
        time.sleep(3.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
