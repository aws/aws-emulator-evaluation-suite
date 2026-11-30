"""run-instances-volume-and-interface-tag-specifications-tag-the-launched-resources."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-volume-and-interface-tag-specifications-tag-the-launched-resources"
GROUP = "tagging"
SERVICES = ['ec2']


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


def _tag_spec(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": name}]}]


def _zone(ec2) -> str:
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones)[0]


def _poll(probe, predicate, *, what: str, budget_s: float = 240.0, interval_s: float = 2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if predicate(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {budget_s}s; last value {value!r}")
        time.sleep(interval_s)


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _terminate(ec2, instance_id: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _poll(lambda: _instance(ec2, instance_id)["State"]["Name"], lambda s: s == "terminated",
              what=f"{instance_id} terminated", budget_s=600)
    return _teardown(undo, "InvalidInstanceID.NotFound")


def _network(ctx, ec2, name: str, cidr: str, **vpc_kwargs) -> tuple[str, str, str]:
    """A VPC with one subnet in the first zone: (vpc_id, subnet_id, zone)."""
    zone = _zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec("vpc", name),
                            **vpc_kwargs)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id, zone


def _image(ctx) -> str:
    return ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

def _state_tolerant(ec2, instance_id: str) -> str:
    # DescribeInstances can 404 for a moment right after RunInstances returns.
    try:
        return _instance(ec2, instance_id)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "pending"
        raise


def _launch(ctx, ec2, name, subnet_id, **kw):
    instance_id = ec2.run_instances(
        ImageId=_image(ctx), InstanceType=kw.pop("InstanceType", "t3.micro"), MinCount=1, MaxCount=1,
        SubnetId=subnet_id, **kw)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_terminate(ec2, instance_id))
    _poll(lambda: _state_tolerant(ec2, instance_id), lambda s: s == "running",
          what=f"{instance_id} running")
    return instance_id


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """RunInstances TagSpecifications for volume and network-interface tag the instance's root volume and
    primary network interface, and tag filters find each of them.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-runtags-")
    _, subnet_id, _ = _network(ctx, ec2, name, "10.204.0.0/24")
    vol_tag = {"Key": "sim2real-part", "Value": f"{name}-vol"}
    nic_tag = {"Key": "sim2real-part", "Value": f"{name}-nic"}
    instance_id = _launch(ctx, ec2, name, subnet_id, TagSpecifications=[
        {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]},
        {"ResourceType": "volume", "Tags": [vol_tag]},
        {"ResourceType": "network-interface", "Tags": [nic_tag]}])
    inst = _instance(ec2, instance_id)
    volume_id = inst["BlockDeviceMappings"][0]["Ebs"]["VolumeId"]
    eni_id = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
    vtags = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0].get("Tags", [])
    ntags = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0].get("TagSet", [])
    assert vol_tag in vtags, f"root volume {volume_id} carries tags {vtags!r}, expected {vol_tag!r}"
    assert nic_tag in ntags, f"primary interface {eni_id} carries tags {ntags!r}, expected {nic_tag!r}"
    by_tag = [v["VolumeId"] for v in ec2.describe_volumes(
        Filters=[{"Name": "tag:sim2real-part", "Values": [vol_tag["Value"]]}])["Volumes"]]
    assert by_tag == [volume_id], f"tag filter on volumes returned {by_tag!r}, expected [{volume_id!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
