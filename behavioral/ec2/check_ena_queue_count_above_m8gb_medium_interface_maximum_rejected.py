"""ena-queue-count-above-m8gb-medium-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-m8gb-medium-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

INSTANCE_TYPE = "m8gb.medium"
# Documented per-interface ENA queue maximum for m8gb.medium; ENA queue counts are powers of 2.
MAX_PER_INTERFACE = 1
NEXT_POWER = 2
# m8gb.large defaults to 2 queues per interface, so a launch reading 1 shows the count was applied.
CONTROL_TYPE = "m8gb.large"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _refusal(fn, on_success):
    """(code, message) of the ClientError ``fn`` raises; a success is handed to ``on_success``, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_success(result)
    raise AssertionError(f"expected the launch to be refused, but it succeeded: {result!r}")


def _terminate(ec2, instance_id, budget_s=600.0):
    """Terminate ``instance_id`` and wait until it reads terminated; only not-found means gone."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after {budget_s}s of waiting to terminate")
        time.sleep(2)


def _zone_subnets(ec2, net):
    """The network's subnets, in zone order, whose zone is available and offers both types."""
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE, CONTROL_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {
        zone
        for zone in {o["Location"] for o in offerings}
        if {o["InstanceType"] for o in offerings if o["Location"] == zone} == {INSTANCE_TYPE, CONTROL_TYPE}
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z["ZoneName"] in net.subnets
    )
    assert usable, f"no available zone of the network offers {INSTANCE_TYPE}: offered {sorted(offered)!r}"
    return [net.subnets[z] for z in usable]


def _launch_args(ami, subnet_id, group_id, name, queues, instance_type=INSTANCE_TYPE):
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    return {
        "ImageId": ami,
        "InstanceType": instance_type,
        "MinCount": 1,
        "MaxCount": 1,
        "NetworkInterfaces": [
            {
                "DeviceIndex": 0,
                "SubnetId": subnet_id,
                "Groups": [group_id],
                "AssociatePublicIpAddress": False,
                "EnaQueueCount": queues,
            }
        ],
        "TagSpecifications": [
            {"ResourceType": rt, "Tags": tag_list}
            for rt in ("instance", "volume", "network-interface")
        ],
    }


def _instances_named(ec2, name):
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name]}]
    )
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _primary(ec2, instance_id):
    """(instance type, primary attachment) of ``instance_id``, asserting it has one interface."""
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    interfaces = instance["NetworkInterfaces"]
    assert len(interfaces) == 1, f"expected one network interface, got {len(interfaces)}"
    return instance["InstanceType"], interfaces[0]["Attachment"]


def _type_after_change(ec2, instance_id, wanted, budget_s=120.0):
    """Read the instance until its type is ``wanted`` or the budget runs out: a read may trail a change."""
    deadline = time.monotonic() + budget_s
    while True:
        itype, attachment = _primary(ec2, instance_id)
        if itype == wanted or time.monotonic() > deadline:
            return itype, attachment
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances on m8gb.medium refuses an ENA queue count of 2 with InvalidParameterValue and
    launches nothing, while an interface launched with 1 queue keeps it when its stopped instance
    becomes an m8gb.medium, whose per-interface maximum is 1.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    net = ctx.network()
    subnets = _zone_subnets(ec2, net)

    over_name = ctx.unique_name("sim2real-ena-over-")
    code, message = _refusal(
        lambda: ec2.run_instances(
            **_launch_args(ami, subnets[0], net.security_group_id, over_name, NEXT_POWER)
        ),
        lambda r: [
            ctx.on_cleanup(lambda iid=i["InstanceId"]: _terminate(ec2, iid)) for i in r["Instances"]
        ],
    )
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum "
        f"allowed value of {MAX_PER_INTERFACE}",
    )
    assert (code, message) == expected, f"over-maximum launch answered {(code, message)!r}, expected {expected!r}"
    leaked = _instances_named(ec2, over_name)
    assert leaked == [], f"the refused launch left {len(leaked)} instance(s) behind"

    ok_name = ctx.unique_name("sim2real-ena-max-")
    instance_id = None
    for subnet_id in subnets:
        try:
            launched = ec2.run_instances(
                **_launch_args(
                    ami, subnet_id, net.security_group_id, ok_name, MAX_PER_INTERFACE, CONTROL_TYPE
                )
            )
        except ClientError as exc:
            # A zone short of capacity for the type is skipped for the next offering zone.
            if exc.response["Error"]["Code"] == "InsufficientInstanceCapacity":
                continue
            raise
        instance_id = launched["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
        break
    assert instance_id, f"no zone had capacity for {CONTROL_TYPE} across {len(subnets)} subnet(s)"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    itype, attachment = _primary(ec2, instance_id)
    assert itype == CONTROL_TYPE, f"instance type read back {itype!r}, expected {CONTROL_TYPE!r}"
    assert attachment.get("EnaQueueCount") == MAX_PER_INTERFACE, (
        f"the {CONTROL_TYPE} interface reads EnaQueueCount {attachment.get('EnaQueueCount')!r}, "
        f"expected the requested {MAX_PER_INTERFACE} rather than the type's default"
    )

    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": INSTANCE_TYPE})
    itype, attachment = _type_after_change(ec2, instance_id, INSTANCE_TYPE)
    assert itype == INSTANCE_TYPE, f"stopped instance reads type {itype!r}, expected {INSTANCE_TYPE!r}"
    assert attachment.get("EnaQueueCount") == MAX_PER_INTERFACE, (
        f"as {INSTANCE_TYPE} the interface reads EnaQueueCount {attachment.get('EnaQueueCount')!r}, "
        f"expected {MAX_PER_INTERFACE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
