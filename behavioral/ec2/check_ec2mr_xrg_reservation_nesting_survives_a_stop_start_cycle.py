"""ec2mr-xrg-reservation-nesting-survives-a-stop-start-cycle."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-xrg-reservation-nesting-survives-a-stop-start-cycle"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']

_INSTANCE_DEADLINE_S = 600


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert len(images) > 0, "no available al2023 x86_64 AMI is published to this account"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _offered_azs(ec2, instance_type: str) -> list[str]:
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    return sorted(o["Location"] for o in offerings)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One RunInstances call's reservation keeps nesting both instances as their states diverge.

    Stopping one sibling and restarting it must not split the reservation, drop its mate, or mint a
    new ReservationId.
    """
    ec2 = ctx.client("ec2")
    instance_type = "t3.micro"
    offered = set(_offered_azs(ec2, instance_type))
    network = ctx.network()
    az = next((a for a in network.availability_zones if a in offered), None)
    assert az is not None, f"no availability zone in {ctx.region!r} offers {instance_type}"
    subnet_id = network.subnets[az]

    marker = ctx.unique_name("sim2real-xrg-resv-")
    mine = [{"Name": "tag:sim2real-xrg-marker", "Values": [marker]}]
    launched: list[str] = []

    def _terminate_net() -> None:
        if not launched:
            return
        ec2.terminate_instances(InstanceIds=launched)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=launched,
            WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
        )

    ctx.on_cleanup(_terminate_net)

    run_out = ec2.run_instances(
        ImageId=_latest_al2023(ec2), InstanceType=instance_type, MinCount=2, MaxCount=2,
        SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real-xrg-marker", "Value": marker}]}],
    )
    launched.extend(sorted(i["InstanceId"] for i in run_out["Instances"]))

    # The launch response already carries the reservation id, and both instances belong to it.
    reservation_id = run_out["ReservationId"]
    assert reservation_id != "", f"RunInstances returned no ReservationId: {sorted(run_out)!r}"
    assert len(run_out["Instances"]) == 2, (
        f"RunInstances with MinCount=2/MaxCount=2 returned {len(run_out['Instances'])} instance(s), "
        f"expected 2"
    )

    ec2.get_waiter("instance_running").wait(
        InstanceIds=launched,
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    reservations = ec2.describe_instances(Filters=mine)["Reservations"]

    # The claim: ONE reservation, not two.
    assert len(reservations) == 1, (
        f"a single two-instance launch is reported as {len(reservations)} reservation(s) with sizes "
        f"{[len(r['Instances']) for r in reservations]!r}, expected exactly one holding both — one "
        f"reservation per instance loses the fact that they were launched together"
    )
    assert reservations[0]["ReservationId"] == reservation_id, (
        f"DescribeInstances reports reservation {reservations[0]['ReservationId']!r}, but the launch "
        f"returned {reservation_id!r}"
    )
    assert sorted(i["InstanceId"] for i in reservations[0]["Instances"]) == launched, (
        f"the reservation holds {sorted(i['InstanceId'] for i in reservations[0]['Instances'])!r}, "
        f"expected both launched instances {launched!r}"
    )

    # And the flattening the task's own --query performs still yields two rows, so the nesting is
    # the only thing that differs — this is what makes the defect invisible to the count.
    flat = [i["InstanceId"] for r in reservations for i in r["Instances"]]
    assert sorted(flat) == launched, (
        f"Reservations[].Instances[] flattened to {sorted(flat)!r}, expected {launched!r}"
    )

    # Now make the two siblings diverge: stop one, leave the other running. The reservation must
    # keep nesting both — a state change on one instance is not a reason to split the launch group.
    stopped_id, running_id = launched[0], launched[1]
    ec2.stop_instances(InstanceIds=[stopped_id])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[stopped_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    after_stop = ec2.describe_instances(Filters=mine)["Reservations"]
    assert len(after_stop) == 1, (
        f"after stopping {stopped_id!r}, the pair is reported as {len(after_stop)} reservation(s) "
        f"with sizes {[len(r['Instances']) for r in after_stop]!r}; a state change on one sibling "
        f"must not split the reservation that launched them together"
    )
    assert after_stop[0]["ReservationId"] == reservation_id, (
        f"after the stop, DescribeInstances reports reservation "
        f"{after_stop[0]['ReservationId']!r}, not the original {reservation_id!r}"
    )
    states = {i["InstanceId"]: i["State"]["Name"] for i in after_stop[0]["Instances"]}
    assert states == {stopped_id: "stopped", running_id: "running"}, (
        f"expected {stopped_id!r} stopped and {running_id!r} still running, both inside the one "
        f"reservation {reservation_id!r}; got {states!r}"
    )

    # Restart it: the round trip must land the instance back in the SAME reservation, not a new one.
    ec2.start_instances(InstanceIds=[stopped_id])
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[stopped_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    after_restart = ec2.describe_instances(Filters=mine)["Reservations"]
    assert len(after_restart) == 1, (
        f"after restarting {stopped_id!r}, the pair is reported as {len(after_restart)} "
        f"reservation(s), expected the one original reservation to still hold both"
    )
    assert after_restart[0]["ReservationId"] == reservation_id, (
        f"after the stop/start round trip, the instances are nested under "
        f"{after_restart[0]['ReservationId']!r}, not the original {reservation_id!r} — a round trip "
        f"must not mint a new reservation"
    )
    assert sorted(i["InstanceId"] for i in after_restart[0]["Instances"]) == launched, (
        f"after the round trip the reservation holds "
        f"{sorted(i['InstanceId'] for i in after_restart[0]['Instances'])!r}, expected both of "
        f"{launched!r}"
    )

    # The reservation is owned by this account and names the same owner as its instances.
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert after_restart[0]["OwnerId"] == account, (
        f"the reservation reports OwnerId {after_restart[0]['OwnerId']!r}, expected {account!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
