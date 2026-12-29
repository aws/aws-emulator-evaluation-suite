"""modify-spot-fleet-request-after-cancellation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-spot-fleet-request-after-cancellation-rejected"
GROUP = "state-transitions"
SERVICES = ["ec2"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "spotfleet.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_FLEET_PERMISSIONS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeImages",
                "ec2:DescribeSubnets",
                "ec2:DescribeInstanceStatus",
                "ec2:RequestSpotInstances",
                "ec2:RunInstances",
                "ec2:TerminateInstances",
                "ec2:CreateTags",
            ],
            "Resource": "*",
        }
    ],
}
_INSTANCE_TYPE = "t3.micro"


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _fleet(ec2, fleet_id: str) -> dict:
    configs = ec2.describe_spot_fleet_requests(SpotFleetRequestIds=[fleet_id])[
        "SpotFleetRequestConfigs"
    ]
    assert len(configs) == 1, f"describing one fleet request returned {len(configs)} entries"
    return configs[0]


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by the check's remaining time, never in the past."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _wait_fleet(ec2, fleet_id: str, done, budget_s: float, what: str) -> dict:
    """Poll the fleet request until ``done(config)`` holds, backing off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        config = _fleet(ec2, fleet_id)
        if done(config):
            return config
        if time.monotonic() > deadline:
            raise AssertionError(
                f"fleet request never reached {what} in {budget_s:.0f}s; state "
                f"{config['SpotFleetRequestState']!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cancel_and_wait(ec2, fleet_id: str, budget_s: float) -> None:
    """Cancel the fleet request and wait for its terminal cancelled state."""
    try:
        ec2.cancel_spot_fleet_requests(SpotFleetRequestIds=[fleet_id], TerminateInstances=True)
        _wait_fleet(
            ec2, fleet_id, lambda c: c["SpotFleetRequestState"] == "cancelled", budget_s, "cancelled"
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestId.NotFound":
            raise


def _delete_role(iam, role: str) -> None:
    iam.delete_role(RoleName=role)


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available in the region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _request_fleet(ec2, config: dict) -> str:
    """Request the fleet, retrying while the new fleet role is not yet usable."""
    for attempt in range(8):
        try:
            return ec2.request_spot_fleet(SpotFleetRequestConfig=config)["SpotFleetRequestId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSpotFleetRequestConfig" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Spot Fleet request is modifiable while active, and once cancelled ModifySpotFleetRequest
    is refused with FleetNotInModifiableState, leaving the stored configuration unchanged.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-behav-sfr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(role)}", role_arn
    ), "the created role's ARN does not name this account's role by its name"
    iam.put_role_policy(
        RoleName=role, PolicyName="fleet", PolicyDocument=json.dumps(_FLEET_PERMISSIONS)
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fleet"), "NoSuchEntity")
    )

    name = [{"Key": "Name", "Value": role}, *tag]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.42.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": name}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"the VPC id has an unexpected form: {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.42.1.0/24",
        AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": name}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"the subnet id has an unexpected form: {subnet_id!r}"
    )

    # A maintain fleet accepts a target capacity of 0, so no instance is launched.
    config = {
        "IamFleetRole": role_arn,
        "AllocationStrategy": "lowestPrice",
        "TargetCapacity": 0,
        "Type": "maintain",
        "LaunchSpecifications": [
            {"ImageId": _amazon_linux_image(ec2), "InstanceType": _INSTANCE_TYPE, "SubnetId": subnet_id}
        ],
        "TagSpecifications": [{"ResourceType": "spot-fleet-request", "Tags": name}],
    }
    fleet_id = _request_fleet(ec2, config)
    ctx.on_cleanup(lambda: _cancel_and_wait(ec2, fleet_id, _budget(ctx, 900)))
    assert fleet_id.startswith("sfr-"), f"fleet request id has an unexpected form: {fleet_id[:4]!r}"

    _wait_fleet(
        ec2, fleet_id, lambda c: c["SpotFleetRequestState"] == "active", _budget(ctx, 300), "active"
    )

    # The request takes the lower-case enum value; the stored configuration reads it back
    # as NoTermination.
    accepted = ec2.modify_spot_fleet_request(
        SpotFleetRequestId=fleet_id, ExcessCapacityTerminationPolicy="noTermination"
    )
    assert accepted["Return"] is True, f"modifying the active fleet answered {accepted!r}"
    modified = _wait_fleet(
        ec2,
        fleet_id,
        lambda c: c["SpotFleetRequestState"] == "active"
        and c["SpotFleetRequestConfig"].get("ExcessCapacityTerminationPolicy") == "NoTermination",
        _budget(ctx, 300),
        "active with the modified termination policy",
    )
    assert modified["SpotFleetRequestConfig"]["TargetCapacity"] == 0, (
        f"target capacity is {modified['SpotFleetRequestConfig']['TargetCapacity']!r}, expected 0"
    )

    cancelled = ec2.cancel_spot_fleet_requests(
        SpotFleetRequestIds=[fleet_id], TerminateInstances=True
    )
    assert cancelled["UnsuccessfulFleetRequests"] == [], (
        f"cancelling the active fleet failed: {cancelled['UnsuccessfulFleetRequests']!r}"
    )
    ids = [r["SpotFleetRequestId"] for r in cancelled["SuccessfulFleetRequests"]]
    assert ids == [fleet_id], f"cancel reported {len(ids)} successful requests, expected this one"
    _wait_fleet(
        ec2,
        fleet_id,
        lambda c: c["SpotFleetRequestState"] == "cancelled",
        _budget(ctx, 900),
        "cancelled",
    )

    code, message = _error(
        lambda: ec2.modify_spot_fleet_request(
            SpotFleetRequestId=fleet_id, ExcessCapacityTerminationPolicy="default"
        )
    )
    assert code == "FleetNotInModifiableState", f"modifying the cancelled fleet gave {code!r}"
    assert message == f"Fleet Request: {fleet_id} is not in a modifiable state.", f"modifying the cancelled fleet said {message!r}"

    after = _fleet(ec2, fleet_id)
    assert after["SpotFleetRequestState"] == "cancelled", (
        f"the refused modify moved the fleet to {after['SpotFleetRequestState']!r}"
    )
    policy = after["SpotFleetRequestConfig"].get("ExcessCapacityTerminationPolicy")
    assert policy == "NoTermination", f"the refused modify changed the policy to {policy!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
