"""operator-managed-filter-separates-an-unmanaged-instance."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "operator-managed-filter-separates-an-unmanaged-instance"
GROUP = "instances"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"


def _poll(read, done, what, budget_s):
    """Call ``read`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _ids_matching(ec2, filters):
    """Instance ids DescribeInstances returns for ``filters``, across every page."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=filters)
    return sorted(
        i["InstanceId"] for page in pages for r in page["Reservations"] for i in r["Instances"]
    )


def _state(ec2, instance_id):
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else None


def _terminate(ec2, instance_id, budget_s=600.0):
    """Terminate the instance and wait until EC2 reports it terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _poll(
        lambda: _state(ec2, instance_id),
        lambda s: s in (None, "terminated"),
        f"termination of {instance_id}",
        budget_s,
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An instance a customer launches itself reports Operator.Managed false, so the
    operator.managed=true filter leaves it out while operator.managed=false returns it.
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public parameter gave no AMI id: {ami!r}"

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}: {net.availability_zones!r}"

    marker = ctx.unique_name("sim2real-opmgd-")
    tag = [{"Key": "sim2real", "Value": marker}]
    launched = ec2.run_instances(
        ImageId=ami,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=net.subnets[zones[0]],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag},
            {"ResourceType": "volume", "Tags": tag},
        ],
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid), holds_earlier=True)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r}"

    by_tag = {"Name": "tag:sim2real", "Values": [marker]}
    unmanaged = _poll(
        lambda: _ids_matching(ec2, [by_tag, {"Name": "operator.managed", "Values": ["false"]}]),
        lambda ids: instance_id in ids,
        "the instance under operator.managed=false",
        300.0,
    )
    assert unmanaged == [instance_id], (
        f"operator.managed=false with the instance's tag: expected only it, got {unmanaged!r}"
    )

    tagged = _ids_matching(ec2, [by_tag])
    assert tagged == [instance_id], f"the tag alone selects {tagged!r}, expected the instance"
    managed = _ids_matching(ec2, [by_tag, {"Name": "operator.managed", "Values": ["true"]}])
    assert managed == [], (
        f"operator.managed=true must leave out a customer-launched instance, got {managed!r}"
    )
    by_id = _ids_matching(
        ec2,
        [
            {"Name": "instance-id", "Values": [instance_id]},
            {"Name": "operator.managed", "Values": ["true"]},
        ],
    )
    assert by_id == [], f"operator.managed=true with the instance's id returned {by_id!r}"

    real = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    operator = real.get("Operator")
    assert operator is not None and operator.get("Managed") is False, (
        f"a customer-launched instance must report Operator.Managed false, got {operator!r}"
    )
    assert "Principal" not in operator, f"an unmanaged instance names a principal: {operator!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
