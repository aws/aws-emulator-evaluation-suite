"""describe-instances-reports-image-type-and-public-ip-of-the-launch."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-reports-image-type-and-public-ip-of-the-launch"
GROUP = "instance-description"
SERVICES = ["ec2"]

_VPC_BLOCK = "10.58.0.0/16"
_SUBNET_BLOCK = "10.58.20.0/24"
_KIND = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _tagset(label: str, role: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label},
            {"Key": "role", "Value": role}]


def _absent_ok(call, *missing: str):
    """A cleanup step whose only tolerated failure is the resource's own not-found code."""
    def _go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return _go


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _until(fetch, ok, cap_s: float, label: str):
    """Poll ``fetch`` until ``ok`` holds, reading first; raise naming ``label`` on timeout."""
    end = time.monotonic() + cap_s
    seen = None
    while True:
        seen = fetch()
        if ok(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{label} did not happen within {cap_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _one(ec2, iid: str) -> dict:
    """One instance; an id not yet visible to DescribeInstances is reported as still pending."""
    try:
        return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    return {"InstanceId": iid, "State": {"Name": "pending"}}


def _terminate_and_wait(ctx, ec2, iid: str):
    def _go() -> None:
        _absent_ok(lambda: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")()
        _until(lambda: _one(ec2, iid)["State"]["Name"], lambda s: s == "terminated",
               _cap(ctx, 420.0), f"termination of {iid}")
    return _go


def _remove_group(ec2, gid: str):
    def _go() -> None:
        for n in range(8):
            try:
                ec2.delete_security_group(GroupId=gid)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or n == 7:
                    raise
            time.sleep(min(3 * 2 ** n, 30))
    return _go


def _usable_zone(ec2) -> str:
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_KIND]}]
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offers}
    live = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    picks = sorted(z["ZoneName"] for z in live if z["ZoneName"] in offered)
    assert picks, f"{_KIND} is offered in no available zone: {sorted(offered)!r}"
    return picks[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstances reports the launched ImageId and InstanceType, and a PublicIpAddress equal to
    the primary interface's association only for the instance launched with a public address.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dipub-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_BLOCK, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _tagset(label, "network")}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_absent_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    gateway = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": _tagset(label, "gateway")}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_absent_ok(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                              "InvalidInternetGatewayID.NotFound"))
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", gateway), f"CreateInternetGateway returned id {gateway!r}"
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id)
    ctx.on_cleanup(_absent_ok(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_BLOCK, AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tagset(label, "subnet")}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_absent_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                              "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned id {subnet_id!r}"
    # No ingress rule: the public address answers nothing.
    sg_id = ec2.create_security_group(
        GroupName=label, Description="sim2real no ingress", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tagset(label, "group")}],
    )["GroupId"]
    ctx.on_cleanup(_remove_group(ec2, sg_id))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"CreateSecurityGroup returned id {sg_id!r}"

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the AMI parameter resolved to {ami!r}"

    def _launch(role: str, **net) -> str:
        iid = ec2.run_instances(
            ImageId=ami, InstanceType=_KIND, MinCount=1, MaxCount=1, **net,
            TagSpecifications=[{"ResourceType": "instance", "Tags": _tagset(label, role)},
                               {"ResourceType": "volume", "Tags": _tagset(label, role)}],
        )["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_terminate_and_wait(ctx, ec2, iid))
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned id {iid!r}"
        return iid

    public = _launch("public", NetworkInterfaces=[{
        "DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [sg_id], "AssociatePublicIpAddress": True}])
    private = _launch("private", SubnetId=subnet_id, SecurityGroupIds=[sg_id])

    pub = _until(lambda: _one(ec2, public),
                 lambda i: i["State"]["Name"] == "running" and bool(i.get("PublicIpAddress")),
                 _cap(ctx, 420.0), f"{public} running with a public address")
    priv = _until(lambda: _one(ec2, private), lambda i: i["State"]["Name"] == "running",
                  _cap(ctx, 420.0), f"{private} running")

    for inst in (pub, priv):
        assert inst["ImageId"] == ami, f"{inst['InstanceId']} reports ImageId {inst['ImageId']!r}, launched {ami!r}"
        assert inst["InstanceType"] == _KIND, (
            f"{inst['InstanceId']} reports InstanceType {inst['InstanceType']!r}, launched {_KIND!r}")

    address = ipaddress.ip_address(pub["PublicIpAddress"])
    assert address.version == 4, f"PublicIpAddress {pub['PublicIpAddress']!r} is not IPv4"
    assert address not in ipaddress.ip_network(_SUBNET_BLOCK), (
        f"PublicIpAddress {address} sits inside the private subnet {_SUBNET_BLOCK}")
    assert pub["PublicIpAddress"] != pub["PrivateIpAddress"], f"public and private address agree: {pub!r}"
    assert "PublicIpAddress" not in priv, (
        f"{private} launched without a public address reports PublicIpAddress {priv.get('PublicIpAddress')!r}")

    eni = pub["NetworkInterfaces"][0]["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"the primary interface id is {eni!r}"
    eni_view = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert eni_view.get("Association", {}).get("PublicIp") == pub["PublicIpAddress"], (
        f"interface association {eni_view.get('Association')!r} differs from "
        f"PublicIpAddress {pub['PublicIpAddress']!r}")

    found = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "ip-address", "Values": [pub["PublicIpAddress"]]},
                     {"Name": "vpc-id", "Values": [vpc_id]}])
        for r in page["Reservations"] for i in r["Instances"]
    ]
    assert found == [public], f"the ip-address filter matched {found!r}, expected only {public!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
