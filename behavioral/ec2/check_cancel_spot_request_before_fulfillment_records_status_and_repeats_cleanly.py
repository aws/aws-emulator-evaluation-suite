"""cancel-spot-request-before-fulfillment-records-status-and-repeats-cleanly."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-spot-request-before-fulfillment-records-status-and-repeats-cleanly"
GROUP = "spot-requests"
SERVICES = ["ec2"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, *, budget_s: float = 120.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _request(ec2, request_id: str):
    """The spot request as DescribeSpotInstanceRequests reports it, or None while not yet visible."""
    try:
        found = ec2.describe_spot_instance_requests(SpotInstanceRequestIds=[request_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSpotInstanceRequestID.NotFound":
            return None
        raise
    reqs = found["SpotInstanceRequests"]
    return reqs[0] if reqs else None


def _cancel_and_end_instances(ec2, request_id: str) -> None:
    """Cancel the request, then terminate any instance it launched and wait until it is gone."""
    ec2.cancel_spot_instance_requests(SpotInstanceRequestIds=[request_id])
    reservations = ec2.describe_instances(
        Filters=[{"Name": "spot-instance-request-id", "Values": [request_id]}]
    )["Reservations"]
    ids = [i["InstanceId"] for r in reservations for i in r["Instances"]]
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A spot request cancelled while still open answers its id with State cancelled, then reads
    back cancelled with status canceled-before-fulfillment and no instance, and cancelling it a
    second time again answers cancelled for that id without an error.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/spot-request-status.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-spot-cancel-")
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"public AMI parameter gave {image_id!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=_tagspec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.62.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    # A start a day away keeps the request open and unfulfilled for the whole check.
    valid_from = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    made = ec2.request_spot_instances(
        InstanceCount=1,
        Type="one-time",
        SpotPrice="0.001",
        ValidFrom=valid_from,
        LaunchSpecification={"ImageId": image_id, "InstanceType": "t3.micro", "SubnetId": subnet_id},
        TagSpecifications=_tagspec("spot-instances-request", name),
    )["SpotInstanceRequests"]
    assert len(made) == 1, f"RequestSpotInstances returned {len(made)} requests for a count of 1"
    request_id = made[0]["SpotInstanceRequestId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _cancel_and_end_instances(ec2, request_id),
            "InvalidSpotInstanceRequestID.NotFound",
        )
    )
    assert re.fullmatch(r"sir-[0-9a-z]{8,17}", request_id), f"spot request id {request_id!r}"

    opened = _wait_for(
        lambda: _request(ec2, request_id),
        lambda r: r is not None and r["State"] == "open",
        "the request reading back open",
    )
    assert not opened.get("InstanceId"), "a request valid only from tomorrow names an instance"

    first = ec2.cancel_spot_instance_requests(SpotInstanceRequestIds=[request_id])
    entries = first["CancelledSpotInstanceRequests"]
    assert [(e["SpotInstanceRequestId"] == request_id, e["State"]) for e in entries] == [
        (True, "cancelled")
    ], f"the first cancel answered {[e['State'] for e in entries]!r} for {len(entries)} entries"

    final = _wait_for(
        lambda: _request(ec2, request_id),
        lambda r: r is not None and r["State"] == "cancelled",
        "the request reading back cancelled",
    )
    assert final["Status"]["Code"] == "canceled-before-fulfillment", (
        f"a request cancelled while open reads back status {final['Status']['Code']!r}"
    )
    assert not final.get("InstanceId"), "a request cancelled before fulfilment names an instance"
    launched = ec2.describe_instances(
        Filters=[{"Name": "spot-instance-request-id", "Values": [request_id]}]
    )["Reservations"]
    assert launched == [], f"the cancelled request launched {len(launched)} reservations"

    second = ec2.cancel_spot_instance_requests(SpotInstanceRequestIds=[request_id])
    again = second["CancelledSpotInstanceRequests"]
    assert [(e["SpotInstanceRequestId"] == request_id, e["State"]) for e in again] == [
        (True, "cancelled")
    ], f"the second cancel answered {[e['State'] for e in again]!r} for {len(again)} entries"
    after = _request(ec2, request_id)
    assert after is not None and after["State"] == "cancelled", (
        f"after a second cancel the request reads {after and after['State']!r}"
    )
    assert after["Status"]["Code"] == "canceled-before-fulfillment", (
        f"a second cancel moved the status to {after['Status']['Code']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
