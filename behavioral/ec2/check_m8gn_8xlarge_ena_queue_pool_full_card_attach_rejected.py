"""m8gn-8xlarge-ena-queue-pool-full-card-attach-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8gn-8xlarge-ena-queue-pool-full-card-attach-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the asserted bound is this size's own documented per-card queue pool
_TYPE = "m8gn.8xlarge"
_PER_INTERFACE_MAX = 32
_CARD_POOL = 128
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, but a not-found code passes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 300.0):
    """Read until ``done(value)``, backing off from 2 s; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _instance(ec2, instance_id: str):
    """The instance's description, or None while a new id is not yet visible to reads."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "terminated",
        f"instance {instance_id} terminated", 600.0,
    )


def _delete_eni(ec2, eni_id: str) -> None:
    """Delete the interface once the terminated instance has released it."""
    _wait_for(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0][
            "Status"],
        lambda s: s == "available", f"interface {eni_id} available", 300.0,
    )
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _launch_refusal(ctx, ec2, **kwargs) -> tuple:
    """(code, message) RunInstances is refused with; a launch that succeeds is terminated, then raises."""
    try:
        resp = ec2.run_instances(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in resp["Instances"]]
    for iid in ids:
        ctx.on_cleanup(_teardown(lambda i=iid: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
    raise AssertionError(f"RunInstances was expected to be refused but launched {len(ids)} instance(s)")


def _attach_refusal(ec2, **kwargs) -> tuple:
    """(code, message) AttachNetworkInterface is refused with; an unexpected attach raises."""
    try:
        ec2.attach_network_interface(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("AttachNetworkInterface was expected to be refused but it attached")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m8gn.8xlarge the interfaces of network card 0 share a pool of 128 ENA queues: four at 32
    launch, a fifth is refused at launch and at attach, and attaches once one is detached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enapool-")

    offered = sorted(
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    )
    assert offered, f"{_TYPE} is offered in no availability zone of {ctx.region}"

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=_tagged("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=offered[0],
        TagSpecifications=_tagged("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    # Created before the instance, so its delete runs after the instance has terminated.
    spare_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name,
        TagSpecifications=_tagged("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, spare_id), "InvalidNetworkInterfaceID.NotFound"))

    full = _CARD_POOL // _PER_INTERFACE_MAX
    launch = dict(
        ImageId=_IMAGE, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        TagSpecifications=_tagged("instance", name),
    )

    def interfaces(count: int) -> list:
        return [{"DeviceIndex": i, "SubnetId": subnet_id, "EnaQueueCount": _PER_INTERFACE_MAX}
                for i in range(count)]

    pool_msg = ("The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
                f"maximum allowed value of {_CARD_POOL}")
    got = _launch_refusal(ctx, ec2, **launch, NetworkInterfaces=interfaces(full + 1))
    assert got == ("InvalidParameterValue", pool_msg), (
        f"launching {full + 1} interfaces of {_PER_INTERFACE_MAX} queues gave {got!r}, expected "
        f"('InvalidParameterValue', {pool_msg!r})"
    )
    in_subnet = ec2.describe_instances(Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    leaked = [i["InstanceId"] for r in in_subnet["Reservations"] for i in r["Instances"]]
    assert leaked == [], f"the refused launch left {len(leaked)} instance(s) in the subnet"

    instance_id = ec2.run_instances(**launch, NetworkInterfaces=interfaces(full))["Instances"][0][
        "InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    described = _wait_for(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] in ("running", "terminated", "stopped"),
        f"instance {instance_id} running", 600.0,
    )
    assert described["State"]["Name"] == "running", (
        f"the instance launched with a full queue pool reached {described['State']['Name']!r}"
    )
    by_index = {n["Attachment"]["DeviceIndex"]: n for n in described["NetworkInterfaces"]}
    assert sorted(by_index) == list(range(full)), (
        f"the instance has interfaces at device indexes {sorted(by_index)}, expected 0..{full - 1}"
    )
    queues = {i: n["Attachment"].get("EnaQueueCount") for i, n in by_index.items()}
    assert set(queues.values()) == {_PER_INTERFACE_MAX}, (
        f"interface queue counts by device index are {queues!r}, expected {_PER_INTERFACE_MAX} each"
    )

    got = _attach_refusal(
        ec2, NetworkInterfaceId=spare_id, InstanceId=instance_id, DeviceIndex=full, EnaQueueCount=1,
    )
    assert got == ("InvalidParameterValue", pool_msg), (
        f"attaching one more queue to a full card gave {got!r}, expected "
        f"('InvalidParameterValue', {pool_msg!r})"
    )
    spare = ec2.describe_network_interfaces(NetworkInterfaceIds=[spare_id])["NetworkInterfaces"][0]
    assert spare["Status"] == "available" and "Attachment" not in spare, (
        f"after the refused attach the spare interface reads status {spare['Status']!r} with "
        f"attachment {spare.get('Attachment')!r}"
    )

    last = by_index[full - 1]
    last_id = last["NetworkInterfaceId"]
    # A detached launch interface is no longer deleted with the instance.
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, last_id), "InvalidNetworkInterfaceID.NotFound"))
    ec2.detach_network_interface(AttachmentId=last["Attachment"]["AttachmentId"])
    _wait_for(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[last_id])["NetworkInterfaces"][0][
            "Status"],
        lambda s: s == "available", f"interface {last_id} detached", 300.0,
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=spare_id, InstanceId=instance_id, DeviceIndex=full,
        EnaQueueCount=_PER_INTERFACE_MAX,
    )
    attached = _wait_for(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[spare_id])["NetworkInterfaces"][0],
        lambda n: n.get("Attachment", {}).get("Status") == "attached",
        f"interface {spare_id} attached", 300.0,
    )
    assert attached["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the spare interface reads {attached['Attachment'].get('EnaQueueCount')!r} queues once the "
        f"card has room, expected {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
