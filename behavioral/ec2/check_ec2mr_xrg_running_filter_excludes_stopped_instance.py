"""ec2mr-xrg-running-filter-excludes-stopped-instance."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "ec2mr-xrg-running-filter-excludes-stopped-instance"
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stopping one of two instances moves it out of the running filter and into the stopped one.

    The two instance-state-name filters partition the pair at every point in the transition:
    an inventory count keyed on either filter is wrong the moment any instance is ever stopped.
    """
    ec2 = ctx.client("ec2")
    instance_type = "t3.micro"
    azs = _offered_azs(ec2, instance_type)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers {instance_type}"

    network = ctx.network().subnets
    subnets = [network[az] for az in azs if az in network]
    assert len(subnets) > 0, f"no shared-network subnet in an {instance_type}-offering zone {azs!r}"

    marker = ctx.unique_name("sim2real-xrg-state-")
    mine = [{"Name": "tag:sim2real-xrg-marker", "Values": [marker]}]
    launched: list[str] = []

    def _terminate_net() -> None:
        if not launched:
            return
        try:
            ec2.terminate_instances(InstanceIds=launched)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=launched,
            WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
        )

    ctx.on_cleanup(_terminate_net)

    run_out = ec2.run_instances(
        ImageId=_latest_al2023(ec2), InstanceType=instance_type, MinCount=2, MaxCount=2,
        SubnetId=subnets[0],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real-xrg-marker", "Value": marker}]}],
    )
    launched.extend(sorted(i["InstanceId"] for i in run_out["Instances"]))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=launched,
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    def _matching(state: str) -> list[str]:
        return sorted(
            i["InstanceId"]
            for r in ec2.describe_instances(
                Filters=mine + [{"Name": "instance-state-name", "Values": [state]}]
            )["Reservations"]
            for i in r["Instances"]
        )

    # Both running: the filter matches both, and the stopped filter matches neither.
    assert _matching("running") == launched, (
        f"the running filter matched {_matching('running')!r}, expected both launched instances "
        f"{launched!r}"
    )
    assert _matching("stopped") == [], (
        f"the stopped filter matched {_matching('stopped')!r} while both instances are running, "
        f"expected []"
    )

    # Stop exactly one and poll to the terminal state.
    victim, survivor = launched[0], launched[1]
    ec2.stop_instances(InstanceIds=[victim])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[victim],
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    # The transition moved it between the two filters, and the survivor did not move.
    still_running = _matching("running")
    assert still_running == [survivor], (
        f"after stopping {victim!r} the running filter matched {still_running!r}, expected only "
        f"{[survivor]!r} — a count of 2 here means the filter is being ignored"
    )
    now_stopped = _matching("stopped")
    assert now_stopped == [victim], (
        f"the stopped filter matched {now_stopped!r}, expected exactly [{victim!r}]"
    )

    # The two filters partition the pair: complementary, not overlapping, and jointly complete.
    assert set(still_running) & set(now_stopped) == set(), (
        f"an instance matched both filters: running={still_running!r} stopped={now_stopped!r}"
    )
    assert sorted(still_running + now_stopped) == launched, (
        f"the two filters together matched {sorted(still_running + now_stopped)!r}, expected all "
        f"of {launched!r} — an unfiltered read still sees both instances"
    )

    # The instance's own state field agrees with the filter that matched it.
    state = ec2.describe_instances(InstanceIds=[victim])[
        "Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state == "stopped", (
        f"instance {victim!r} reports state {state!r} while the stopped filter matched it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
