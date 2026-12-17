"""ena-queue-count-above-two-per-interface-on-m8i-large-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-two-per-interface-on-m8i-large-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8i.large"
_PER_INTERFACE = 2
_POOL = 6
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_GONE = ("InvalidInstanceID.NotFound", "InvalidNetworkInterfaceID.NotFound",
         "InvalidAttachmentID.NotFound", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
         "InvalidVpcID.NotFound")


def _labels(ctx, kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Name", "Value": ctx.unique_name("sim2real-enaq-")}]}]


def _undo(fn):
    """A cleanup step that tolerates only the EC2 not-found codes and raises anything else."""
    def step() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return step


def _until(read, done, what: str, budget_s: float):
    """Read until done(value); back off from 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _instance_state(ec2, iid: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-listed"
        raise
    return found[0]["Instances"][0]["State"]["Name"]


def _eni(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m8i.large an interface takes at most 2 ENA queues: 2 attaches, 4 is refused and leaves
    the interface detached, and three interfaces at 2 fill the card's pool of 6.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0][
        "NetworkInfo"]["NetworkCards"][0]
    assert (card["MaximumEnaQueueCountPerInterface"], card["MaximumEnaQueueCount"]) == (
        _PER_INTERFACE, _POOL), f"{_TYPE} network card 0 describes as {card!r}"

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.141.0.0/16",
                         TagSpecifications=_labels(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.141.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=_labels(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet)))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-enaq-"), Description="sim2real ena queue limit",
        VpcId=vpc, TagSpecifications=_labels(ctx, "security-group"))["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group)))

    launched = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        MetadataOptions={"HttpTokens": "required"},
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group],
                            "EnaQueueCount": _PER_INTERFACE}],
        TagSpecifications=_labels(ctx, "instance") + _labels(ctx, "volume"),
    )["Instances"][0]
    iid = launched["InstanceId"]

    def _terminate(i=iid) -> None:
        _undo(lambda: ec2.terminate_instances(InstanceIds=[i]))()
        _until(lambda: _instance_state(ec2, i), lambda s: s == "terminated",
               f"{i} terminated", 600.0)
        # The primary interface is released after termination; the subnet delete needs it gone.
        _until(lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
            lambda found: found == [], f"interfaces in {subnet} released", 300.0)

    ctx.on_cleanup(_terminate)
    assert iid.startswith("i-"), f"RunInstances answered instance id {iid!r}"
    _until(lambda: _instance_state(ec2, iid), lambda s: s == "running", f"{iid} running",
           _budget(ctx, 600.0))

    primary = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
        "NetworkInterfaces"]
    assert [n["Attachment"].get("EnaQueueCount") for n in primary] == [_PER_INTERFACE], (
        f"the launched primary interface reads queue counts "
        f"{[n['Attachment'].get('EnaQueueCount') for n in primary]!r}, expected [2]"
    )

    extra = []
    for _ in range(2):
        eni_id = ec2.create_network_interface(
            SubnetId=subnet, Groups=[group],
            TagSpecifications=_labels(ctx, "network-interface"),
        )["NetworkInterface"]["NetworkInterfaceId"]

        def _drop(e=eni_id) -> None:
            try:
                att = _eni(ec2, e).get("Attachment")
            except ClientError as exc:
                if exc.response["Error"]["Code"] in _GONE:
                    return
                raise
            if att:
                _undo(lambda: ec2.detach_network_interface(AttachmentId=att["AttachmentId"],
                                                           Force=True))()
                _until(lambda: _eni(ec2, e)["Status"], lambda s: s == "available",
                       f"{e} detached", 300.0)
            _undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=e))()

        ctx.on_cleanup(_drop)
        assert eni_id.startswith("eni-"), f"CreateNetworkInterface answered id {eni_id!r}"
        extra.append(eni_id)

    over = _PER_INTERFACE * 2
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=extra[0], InstanceId=iid, DeviceIndex=1, EnaQueueCount=over))
    want = ("InvalidParameterValue",
            f"The ENA queue count for an interface on network card 0 exceeds the maximum "
            f"allowed value of {_PER_INTERFACE}")
    assert got == want, f"attaching with {over} queues answered {got!r}, expected {want!r}"
    refused = _eni(ec2, extra[0])
    assert (refused["Status"], refused.get("Attachment")) == ("available", None), (
        f"the refused interface reads {refused['Status']!r} with {refused.get('Attachment')!r}"
    )

    for index, eni_id in enumerate(extra, start=1):
        ec2.attach_network_interface(NetworkInterfaceId=eni_id, InstanceId=iid,
                                     DeviceIndex=index, EnaQueueCount=_PER_INTERFACE)
        _until(lambda e=eni_id: (_eni(ec2, e).get("Attachment") or {}).get("Status"),
               lambda s: s == "attached", f"{eni_id} attached", _budget(ctx, 180.0))

    final = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
        "NetworkInterfaces"]
    counts = sorted((n["Attachment"]["DeviceIndex"], n["Attachment"].get("EnaQueueCount"))
                    for n in final)
    assert counts == [(0, 2), (1, 2), (2, 2)], (
        f"the instance lists (device, queues) {counts!r}, expected three interfaces at 2"
    )
    assert sum(q for _, q in counts) == _POOL, f"queue total {counts!r} is not the pool {_POOL}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
