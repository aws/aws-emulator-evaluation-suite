"""delete-subnet-rejected-while-an-orphaned-interface-survives-instance-termination."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "delete-subnet-rejected-while-an-orphaned-interface-survives-instance-termination"
GROUP = "error-propagation"
SERVICES = ['ec2', 'lambda', 's3']


_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


# ===== self-contained helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _error(fn):
    """The (code, message) of the ClientError fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel: a target accepting
    input real AWS rejects is the strongest signal there is, and a sentinel would turn it into
    something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises.

    Only the resource's own not_found codes mean it is already gone; everything else must surface
    in cleanup_detail rather than disappear, or a delete that fails bills silently.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _usable_az(ec2, instance_type="t3.micro"):
    """An available AZ that offers *instance_type*, derived rather than a literal name.

    AZ names are per-account aliases for different physical zones, so a literal name that works in
    one account can lack the type in the next.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}"
    return zones[0]


def _own_vpc(ctx, cidr, subnet_cidr):
    """A throwaway VPC + subnet in an AZ that offers t3.micro, plus cleanup."""
    ec2 = ctx.client("ec2")
    spec = [{"ResourceType": "vpc", "Tags": _tags_kv()}]
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    az = _usable_az(ec2)
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=az,
                            TagSpecifications=[{"ResourceType": "subnet",
                                                "Tags": _tags_kv()}])["Subnet"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sub["SubnetId"]),
                             "InvalidSubnetID.NotFound"))
    return {"vpc": vpc_id, "subnet": sub, "az": az}


def _wait_instance_state(ec2, instance_id, state, *, timeout_s=180.0):
    """Poll DescribeInstances to a terminal state name, past the not-yet-visible window."""

    def probe():
        try:
            reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return None
            raise
        return reservations[0]["Instances"][0]["State"]["Name"] if reservations else None

    return _poll_until(probe, lambda s: s == state, timeout_s=timeout_s, interval_s=5.0,
                       description=f"instance {instance_id} reaching {state!r}")


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary interface defaults DeleteOnTermination to False, so terminating the instance it
    was attached to detaches but does not delete it, and it keeps pinning the subnet until it is
    deleted itself.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    est = _own_vpc(ctx, "10.84.0.0/16", "10.84.1.0/24")
    subnet_id = est["subnet"]["SubnetId"]

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, Description="sim2real-xsvc neptune carve interface",
        TagSpecifications=[{"ResourceType": "network-interface",
                            "Tags": _tags_kv()}])["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                             "InvalidNetworkInterfaceID.NotFound"))

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": _tags_kv()}])["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
                             "InvalidInstanceID.NotFound"))
    _wait_instance_state(ec2, instance_id, "running")

    attachment_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1)["AttachmentId"]
    attached = _poll_until(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0],
        lambda d: d["Status"] == "in-use", timeout_s=60.0,
        description=f"interface {eni} attaching to {instance_id}")
    assert attached["Attachment"]["AttachmentId"] == attachment_id, (
        f"the interface reports attachment {attached.get('Attachment')!r}, expected attachment "
        f"id {attachment_id!r}"
    )
    assert attached["Attachment"]["DeleteOnTermination"] is False, (
        f"a manually-attached secondary interface must default DeleteOnTermination to False; "
        f"got {attached['Attachment']!r}"
    )

    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_instance_state(ec2, instance_id, "terminated")

    orphaned = _poll_until(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0],
        lambda d: d["Status"] == "available", timeout_s=180.0,
        description=f"interface {eni} detaching once its instance terminated")
    assert orphaned.get("Attachment", {}).get("Status") != "attached", (
        f"after its instance terminated the interface must no longer be attached; got {orphaned!r}"
    )
    assert orphaned["SubnetId"] == subnet_id, (
        f"the orphaned interface reports SubnetId {orphaned['SubnetId']!r}, expected {subnet_id!r}"
    )

    code, message = _error(lambda: ec2.delete_subnet(SubnetId=subnet_id))
    assert (code, message) == (
        "DependencyViolation", f"The subnet '{subnet_id}' has dependencies and cannot be deleted."
    ), (
        f"deleting a subnet whose terminated instance left an orphaned interface behind must fail "
        f"DependencyViolation with the dependency message; got {(code, message)!r} — an emulator "
        f"that deletes the subnet anyway leaves the orphaned interface pointing at nothing"
    )

    # The effect is absent: the refused delete did not partially remove the subnet, and left the
    # orphaned interface, which caused the refusal, untouched.
    still = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"]
    assert len(still) == 1 and still[0]["State"] == "available", (
        f"after the refused delete the subnet must be untouched; describe_subnets returned "
        f"{still!r}"
    )
    survives = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"]
    assert [i["NetworkInterfaceId"] for i in survives] == [eni], (
        f"the refused delete must leave the orphaned interface in place; got {survives!r}"
    )

    # Positive control: remove the only remaining dependency and the identical call succeeds.
    ec2.delete_network_interface(NetworkInterfaceId=eni)
    _poll_until(lambda: [i["NetworkInterfaceId"] for i in ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]],
        lambda ids: ids == [], timeout_s=120.0, interval_s=3.0,
        description=f"interface {eni} gone from {subnet_id}")
    ec2.delete_subnet(SubnetId=subnet_id)
    gone_code, gone_message = _error(lambda: ec2.describe_subnets(SubnetIds=[subnet_id]))
    assert (gone_code, gone_message) == (
        "InvalidSubnetID.NotFound", f"The subnet ID '{subnet_id}' does not exist"
    ), (
        f"after the control delete the subnet must be gone with the specific not-found message; "
        f"got {(gone_code, gone_message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
