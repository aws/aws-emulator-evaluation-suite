"""m8in-48xlarge-ena-queues-beyond-interface-and-card-limits-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8in-48xlarge-ena-queues-beyond-interface-and-card-limits-rejected"
GROUP = "validation"
SERVICES = ['ec2']

# large-instance: the ENA queue limits under test belong to this size; it is never launched
INSTANCE_TYPE = "m8in.48xlarge"
PER_INTERFACE_MAX = 128
CARD_POOL = 768
FULL_CARD = [128, 128, 128, 128, 128, 128]
AL2023_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _labels(rtype: str, label: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "sim2real", "Value": label},
                                             {"Key": "Name", "Value": label}]}]


def _dry_run(ec2, request: dict) -> tuple[str, str]:
    """(code, message) of a DryRun RunInstances; a dry run that answers otherwise raises."""
    try:
        result = ec2.run_instances(DryRun=True, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun RunInstances returned a launch response: {sorted(result)!r}")


def _wait_for(read, done, what: str, budget_s: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _instances_tagged(ec2, label: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [label]}])
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _terminate(ec2, instance_id: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _wait_for(lambda: ec2.describe_instances(InstanceIds=[instance_id])
                  ["Reservations"][0]["Instances"][0]["State"]["Name"],
                  lambda s: s == "terminated", f"{instance_id} terminated", 600)
    return _teardown(undo, "InvalidInstanceID.NotFound")


def _drop_subnet(ec2, subnet_id: str):
    def undo() -> None:
        # Interfaces of a terminated instance release asynchronously; the subnet frees after them.
        _wait_for(lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
            lambda enis: not enis, f"subnet {subnet_id} free of interfaces", 300)
        ec2.delete_subnet(SubnetId=subnet_id)
    return _teardown(undo, "InvalidSubnetID.NotFound")


def _refusal(ctx, ec2, request: dict) -> tuple[str, str]:
    """(code, message) of a RunInstances the check expects refused; a launch is torn down and raises."""
    try:
        launched = ec2.run_instances(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    for inst in launched["Instances"]:
        ctx.on_cleanup(_terminate(ec2, inst["InstanceId"]))
    raise AssertionError(f"RunInstances was expected to be refused but launched "
                         f"{len(launched['Instances'])} instance(s)")


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """An m8in.48xlarge passes a dry run at 128 ENA queues on one interface and at 768 across six,
    and refuses a launch at 129 on one interface or 769 summed on network card 0.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html"""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ena48x-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE}; offered in {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/24",
                            TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.64.0.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_labels("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_drop_subnet(ec2, subnet_id))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned id {subnet_id!r}"
    image_id = ctx.client("ssm").get_parameter(Name=AL2023_X86)["Parameter"]["Value"]

    def request(queues: list[int]) -> dict:
        return {
            "ImageId": image_id, "InstanceType": INSTANCE_TYPE, "MinCount": 1, "MaxCount": 1,
            "NetworkInterfaces": [{"DeviceIndex": i, "SubnetId": subnet_id,
                                   "DeleteOnTermination": True, "EnaQueueCount": q}
                                  for i, q in enumerate(queues)],
            "TagSpecifications": _labels("instance", label) + _labels("network-interface", label),
        }

    would_run = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    got = _dry_run(ec2, request([PER_INTERFACE_MAX]))
    assert got == would_run, f"a dry run with {PER_INTERFACE_MAX} queues on one interface answered {got!r}"
    assert sum(FULL_CARD) == CARD_POOL, f"the full-card layout {FULL_CARD!r} does not sum to {CARD_POOL}"
    got = _dry_run(ec2, request(FULL_CARD))
    assert got == would_run, (
        f"a dry run with {len(FULL_CARD)} interfaces summing to {CARD_POOL} queues answered {got!r}")

    got = _refusal(ctx, ec2, request([PER_INTERFACE_MAX + 1]))
    assert got == ("InvalidParameterValue",
                   "The ENA queue count for an interface on network card 0 exceeds the maximum "
                   f"allowed value of {PER_INTERFACE_MAX}"), (
        f"a launch asking for {PER_INTERFACE_MAX + 1} ENA queues on one interface answered {got!r}")

    got = _refusal(ctx, ec2, request(FULL_CARD + [1]))
    assert got == ("InvalidParameterValue",
                   "The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
                   f"maximum allowed value of {CARD_POOL}"), (
        f"a launch asking for {CARD_POOL + 1} ENA queues across {len(FULL_CARD) + 1} interfaces "
        f"answered {got!r}")
    stray = _instances_tagged(ec2, label)
    assert stray == [], f"the dry runs and refused launches left {len(stray)} instance(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
