"""monitor-instances-on-stopped-instance-survives-start."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-instances-on-stopped-instance-survives-start"
GROUP = "detailed-monitoring"
SERVICES = ["ec2"]

_KIND = "t3.micro"
_CIDR_VPC = "10.72.0.0/16"
_CIDR_SUBNET = "10.72.4.0/24"


def _ignore_missing(call, codes):
    """Undo ``call``; raise anything but the given not-found codes."""
    def go():
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise
    return go


def _net_delete(call, missing):
    """Delete a VPC piece, backing off while an instance's interface still holds it."""
    def go():
        wait = 2.0
        for left in range(9, -1, -1):
            try:
                call()
                return
            except ClientError as err:
                code = err.response["Error"]["Code"]
                if code == missing:
                    return
                if code != "DependencyViolation" or left == 0:
                    raise
            time.sleep(wait)
            wait = min(wait * 2, 20.0)
    return go


def _usable_zone(ec2):
    have = {
        o["Location"]
        for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_KIND]}],
        )
        for o in page["InstanceTypeOfferings"]
    }
    up = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    ]
    usable = sorted(set(up) & have)
    assert usable, f"{_KIND!r} is offered only in {sorted(have)!r}, none of them available"
    return usable[0]


def _image(ec2):
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "architecture", "Values": ["x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no available Amazon-owned Amazon Linux 2023 x86_64 image was found"
    return sorted(found, key=lambda img: img["CreationDate"])[-1]["ImageId"]


def _state(ec2, iid):
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as err:
        # Reads can lag RunInstances: an id just issued may not be known yet.
        if err.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    instances = [i for r in found for i in r["Instances"]]
    assert len(instances) == 1, f"DescribeInstances for one id returned {len(instances)} instances"
    return instances[0]["State"]["Name"], instances[0]["Monitoring"]["State"]


def _until(ec2, iid, want, budget_s=300.0):
    """Poll (instance state, monitoring state) until it equals ``want``."""
    limit = time.monotonic() + budget_s
    while True:
        now = _state(ec2, iid)
        if now == want:
            return
        if time.monotonic() > limit:
            raise AssertionError(f"instance stayed at {now!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """MonitorInstances on a stopped instance answers its id and a Monitoring.State, settles to
    enabled while stopped, and the instance keeps detailed monitoring once it starts again.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-detailed-monitoring.html
    """
    ec2 = ctx.client("ec2")
    marks = [{"Key": "sim2real", "Value": CHECK}]
    zone = _usable_zone(ec2)

    vpc = ec2.create_vpc(
        CidrBlock=_CIDR_VPC, TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_CIDR_SUBNET, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _net_delete(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )

    iid = ec2.run_instances(
        ImageId=_image(ec2), InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet,
        Monitoring={"Enabled": False},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": marks},
            {"ResourceType": "volume", "Tags": marks},
        ],
    )["Instances"][0]["InstanceId"]

    def _terminate(target=iid):
        _ignore_missing(
            lambda: ec2.terminate_instances(InstanceIds=[target]), {"InvalidInstanceID.NotFound"}
        )()
        limit = time.monotonic() + 400
        while True:
            try:
                rows = ec2.describe_instances(InstanceIds=[target])["Reservations"]
            except ClientError as err:
                if err.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                    return
                raise
            names = [i["State"]["Name"] for r in rows for i in r["Instances"]]
            if names == ["terminated"]:
                return
            if time.monotonic() > limit:
                raise AssertionError(f"instance is {names!r} long after TerminateInstances")
            time.sleep(2)

    ctx.on_cleanup(_terminate)
    assert iid.startswith("i-"), f"RunInstances returned instance id {iid!r}"

    _until(ec2, iid, ("running", "disabled"))
    ec2.stop_instances(InstanceIds=[iid])
    _until(ec2, iid, ("stopped", "disabled"))

    answer = ec2.monitor_instances(InstanceIds=[iid])["InstanceMonitorings"]
    assert [m["InstanceId"] for m in answer] == [iid], (
        f"MonitorInstances answered entries for {[m.get('InstanceId') for m in answer]!r}"
    )
    assert answer[0]["Monitoring"]["State"] in ("pending", "enabled"), (
        f"MonitorInstances answered Monitoring.State {answer[0]['Monitoring']['State']!r}"
    )

    _until(ec2, iid, ("stopped", "enabled"))
    ec2.start_instances(InstanceIds=[iid])
    _until(ec2, iid, ("running", "enabled"))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
