"""ena-queue-count-above-the-per-interface-maximum-rejected-on-attach."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-the-per-interface-maximum-rejected-on-attach"
GROUP = "ena-queue-rejection"
SERVICES = ["ec2"]

#: The smallest type the ENA queue tables list with configurable queues and a one-queue ceiling.
_ITYPE = "m8azn.medium"
#: The documented per-interface maximum for this type; one more is the refused request.
_PER_IFACE_MAX = 1
_OVER = _PER_IFACE_MAX * 2  # the next power of 2, so only the per-interface ceiling is broken
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _shaped(value, prefix: str) -> str:
    """``value`` when it has the documented EC2 id form ``<prefix>-`` plus 8 or 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-(?:[0-9a-f]{{8}}|[0-9a-f]{{17}})", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _err(exc: ClientError) -> tuple[str, str]:
    e = exc.response.get("Error", {})
    return e.get("Code", ""), e.get("Message", "")


def _refusal(fn, on_success) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success is registered, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return _err(exc)
    on_success(result)
    raise AssertionError(f"the request should have been refused but succeeded: {result!r}")


def _wait_for(read, done, what: str, ctx, cap_s: float = 600.0):
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_when_free(fn, not_found: str, attempts: int = 10) -> None:
    """Delete, waiting out the dependency an instance holds until it finishes terminating."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = _err(exc)[0]
            if code == not_found:
                return
            if code in ("DependencyViolation", "InvalidNetworkInterface.InUse") and attempt < attempts - 1:
                time.sleep(delay)
                delay = min(delay * 2, 30.0)
                continue
            raise


def _instance(ec2, iid):
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _visible(ec2, iid):
    """The instance, or None while a just-launched id is not yet readable."""
    try:
        return _instance(ec2, iid)
    except ClientError as exc:
        if _err(exc)[0] != "InvalidInstanceID.NotFound":
            raise
        return None


def _terminate(ec2, iid, ctx) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if _err(exc)[0] != "InvalidInstanceID.NotFound":
            raise
        return
    _wait_for(lambda: _instance(ec2, iid)["State"]["Name"], lambda s: s == "terminated",
              f"instance {iid} terminated", ctx, cap_s=600.0)


def _detach(ec2, eni, attachment_id, ctx) -> None:
    try:
        ec2.detach_network_interface(AttachmentId=attachment_id, Force=True)
    except ClientError as exc:
        if _err(exc)[0] not in ("InvalidAttachmentID.NotFound", "InvalidNetworkInterfaceID.NotFound"):
            raise
        return
    _wait_for(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])
              ["NetworkInterfaces"][0]["Status"], lambda s: s == "available",
              f"interface {eni} detached", ctx, cap_s=300.0)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_ITYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone in this region offers {_ITYPE}; offerings: {sorted(offered)!r}"
    return zones[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Attaching an interface with more ENA queues than the type's per-interface maximum is refused
    and leaves it detached; the same attach at the maximum succeeds and the instance reports it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = "ena-queue-attach-limit"

    def tag_spec(*types):
        return [{"ResourceType": t, "Tags": [{"Key": "sim2real", "Value": label}]} for t in types]

    card = ec2.describe_instance_types(InstanceTypes=[_ITYPE])["InstanceTypes"][0][
        "NetworkInfo"]["NetworkCards"][0]
    assert card["MaximumEnaQueueCountPerInterface"] == _PER_IFACE_MAX, (
        f"{_ITYPE} reports a per-interface ENA queue maximum of "
        f"{card['MaximumEnaQueueCountPerInterface']!r}, expected {_PER_IFACE_MAX}"
    )
    zone = _zone(ec2)
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public AMI parameter resolved to {ami!r}"

    vpc = _shaped(ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"][
        "VpcId"], "vpc")
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = _shaped(ec2.create_subnet(VpcId=vpc, CidrBlock="10.42.7.0/24", AvailabilityZone=zone,
                                       TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"],
                     "subnet")
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet),
                                             "InvalidSubnetID.NotFound"))

    eni = _shaped(ec2.create_network_interface(
        SubnetId=subnet, Description=ctx.unique_name("sim2real-ena-queues-"),
        TagSpecifications=tag_spec("network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"], "eni")
    ctx.on_cleanup(lambda: _delete_when_free(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
        "InvalidNetworkInterfaceID.NotFound"))

    iid = _shaped(ec2.run_instances(
        ImageId=ami, InstanceType=_ITYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": _PER_IFACE_MAX}],
        TagSpecifications=tag_spec("instance", "volume"),
    )["Instances"][0]["InstanceId"], "i")
    ctx.on_cleanup(lambda: _terminate(ec2, iid, ctx))

    running = _wait_for(lambda: _visible(ec2, iid),
                        lambda i: i is not None and i["State"]["Name"] == "running",
                        f"instance {iid} running", ctx)
    primary = [n for n in running["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0]
    assert len(primary) == 1, f"expected one primary interface, got {running['NetworkInterfaces']!r}"
    assert primary[0]["Attachment"].get("EnaQueueCount") == _PER_IFACE_MAX, (
        f"the primary interface launched with {_PER_IFACE_MAX} queue reports "
        f"{primary[0]['Attachment'].get('EnaQueueCount')!r}"
    )

    def keep_attachment(result):
        ctx.on_cleanup(lambda a=result["AttachmentId"]: _detach(ec2, eni, a, ctx))

    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=1, EnaQueueCount=_OVER),
        keep_attachment)
    expected = (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card {card['NetworkCardIndex']} "
        f"exceeds the maximum allowed value of {_PER_IFACE_MAX}",
    )
    assert got == expected, (
        f"attaching with {_OVER} ENA queues on {_ITYPE} gave {got!r}"
    )

    after = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert after["Status"] == "available" and "Attachment" not in after, (
        f"the refused attach left the interface as {after['Status']!r} with "
        f"attachment {after.get('Attachment')!r}"
    )
    assert [n["NetworkInterfaceId"] for n in _instance(ec2, iid)["NetworkInterfaces"]] == [
        primary[0]["NetworkInterfaceId"]], "the refused attach added an interface to the instance"

    attached = ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=1, EnaQueueCount=_PER_IFACE_MAX)
    keep_attachment(attached)
    _shaped(attached.get("AttachmentId"), "eni-attach")

    def secondary(inst):
        return [n for n in inst["NetworkInterfaces"] if n["NetworkInterfaceId"] == eni]

    seen = _wait_for(lambda: secondary(_instance(ec2, iid)),
                     lambda s: bool(s) and s[0]["Attachment"]["Status"] == "attached",
                     f"interface {eni} attached", ctx, cap_s=300.0)
    att = seen[0]["Attachment"]
    assert att["AttachmentId"] == attached["AttachmentId"], (
        "the attachment the instance reports is not the one AttachNetworkInterface returned"
    )
    assert att["DeviceIndex"] == 1 and att.get("EnaQueueCount") == _PER_IFACE_MAX, (
        f"the interface attached at the maximum reads back as device {att['DeviceIndex']!r} with "
        f"{att.get('EnaQueueCount')!r} queues, expected device 1 with {_PER_IFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
