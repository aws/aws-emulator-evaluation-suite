"""delete-subnet-blocked-by-live-instance-eni-succeeds-after-termination."""

from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-subnet-blocked-by-live-instance-eni-succeeds-after-termination"
GROUP = "subnet-dependency"
SERVICES = ["ec2"]


# ===== self-contained helpers =====

def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own
    not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(probe, *, timeout_s: float = 180.0, interval_s: float = 5.0, label: str = "condition"):
    """Call probe() until it returns a truthy value; return it, or raise naming the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{label} not reached within {timeout_s}s; last observation {last!r}")


def _instance_reaching(ec2, instance_id: str, target_state: str):
    """A probe for _await: the instance dict once its State.Name equals target_state."""

    def probe():
        try:
            reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return None
            raise
        if not reservations:
            return None
        inst = reservations[0]["Instances"][0]
        return inst if inst["State"]["Name"] == target_state else None

    return probe


def _subnet_has_no_interfaces(ec2, subnet_id: str):
    """A probe for _await: True once no network interface names this subnet any longer."""

    def probe():
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        return not enis

    return probe


def _usable_az(ec2, instance_type: str) -> str:
    """An availability zone in this region that actually offers instance_type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    candidates = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert candidates, (
        f"no available zone in {ec2.meta.region_name!r} offers {instance_type!r}"
    )
    return candidates[0]


def _latest_amazon_linux_2023(ec2) -> str:
    """The most recently published available Amazon Linux 2023 x86_64 AMI id."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available al2023 x86_64 AMI found in this region"
    newest = max(images, key=lambda i: i["CreationDate"])
    return newest["ImageId"]


def expect_error(fn, code: str, message: str) -> None:
    """Assert fn() raises exactly (code, message); raise if it unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message", ""))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(
        f"expected the call to be refused with {(code, message)!r}; it succeeded, returning "
        f"{result!r}"
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSubnet refuses DependencyViolation while a running instance's primary interface
    still names the subnet, and the identical call succeeds on its own once the instance has
    terminated and that interface stops naming any subnet.
    """
    ec2 = ctx.client("ec2")

    vpc_cidr = "10.91.0.0/16"
    subnet_cidr = "10.91.1.0/24"
    name = ctx.unique_name("sim2real-behav-subnetpin-")

    vpc_id = ec2.create_vpc(
        CidrBlock=vpc_cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    az = _usable_az(ec2, "t3.micro")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=subnet_cidr,
        AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=_latest_amazon_linux_2023(ec2),
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Instances"][0]["InstanceId"]

    def _terminate_and_release() -> None:
        """Terminate the instance, then wait until it is terminated and its interface has left
        the subnet, so the subnet and VPC deletes that follow are not blocked."""
        _teardown(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
                  "InvalidInstanceID.NotFound")()
        _await(
            lambda: _instance_reaching(ec2, instance_id, "terminated")()
            or not ec2.describe_instances(
                Filters=[{"Name": "instance-id", "Values": [instance_id]}]
            )["Reservations"],
            timeout_s=300.0, label=f"cleanup: instance {instance_id} reaching terminated",
        )
        _await(
            _subnet_has_no_interfaces(ec2, subnet_id),
            timeout_s=300.0, label=f"cleanup: subnet {subnet_id} losing its last network interface",
        )

    ctx.on_cleanup(_terminate_and_release)

    running = _await(
        _instance_reaching(ec2, instance_id, "running"),
        timeout_s=240.0, label=f"instance {instance_id} reaching running",
    )
    private_ip = running["PrivateIpAddress"]
    assert ipaddress.ip_address(private_ip) in ipaddress.ip_network(subnet_cidr), (
        f"instance {instance_id} private ip {private_ip!r} does not fall inside subnet cidr "
        f"{subnet_cidr!r}"
    )

    _DEPENDENCY_VIOLATION = (
        "DependencyViolation",
        f"The subnet '{subnet_id}' has dependencies and cannot be deleted.",
    )
    expect_error(lambda: ec2.delete_subnet(SubnetId=subnet_id), *_DEPENDENCY_VIOLATION)

    intact = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"]
    assert [s["SubnetId"] for s in intact] == [subnet_id] and intact[0]["State"] == "available", (
        f"the refused delete must leave the subnet describable and available; got {intact!r}"
    )

    ec2.terminate_instances(InstanceIds=[instance_id])
    _await(
        _instance_reaching(ec2, instance_id, "terminated"),
        timeout_s=240.0, label=f"instance {instance_id} reaching terminated",
    )

    # The instance's TERMINATED state and the release of its primary interface are reported as
    # separate transitions; wait for the interface to actually stop naming the subnet.
    _await(
        _subnet_has_no_interfaces(ec2, subnet_id),
        timeout_s=240.0, label=f"subnet {subnet_id} losing its last network interface",
    )

    ec2.delete_subnet(SubnetId=subnet_id)

    _GONE = ("InvalidSubnetID.NotFound", f"The subnet ID '{subnet_id}' does not exist")
    expect_error(lambda: ec2.describe_subnets(SubnetIds=[subnet_id]), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
