"""ec2mr-xrg-instance-counts-are-per-region-not-merged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-instance-counts-are-per-region-not-merged"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']

_INSTANCE_DEADLINE_S = 600
# Two literal, region-pinned endpoints: the claim is that each one counts only its own account, so
# the regions must be two real, distinct AWS regions rather than anything derived from the account.
_REGIONS = ("us-west-1", "us-west-2")
# Deliberately uneven and both nonzero: a store merged across regions would report the SAME total
# in both, and a count frozen at launch time would survive the later termination unchanged.
_LAUNCH_COUNTS = {"us-west-1": 2, "us-west-2": 1}


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code")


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


def _region_running(clients: dict, marker: str) -> dict[str, list[str]]:
    """Every running instance id tagged `marker`, per region, sorted."""
    flt = [{"Name": "tag:sim2real-xrg-marker", "Values": [marker]},
           {"Name": "instance-state-name", "Values": ["running"]}]
    return {
        region: sorted(
            i["InstanceId"]
            for r in ec2.describe_instances(Filters=flt)["Reservations"]
            for i in r["Instances"]
        )
        for region, ec2 in clients.items()
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Per-region counts hold distinct nonzero values and update independently through a termination.

    A merged store answers every region with the same total, or leaves a stale count where a change
    landed; this launches an uneven count per region and recounts after terminating one instance.
    """
    instance_type = "t3.micro"
    clients = {r: ctx.client("ec2", region=r) for r in _REGIONS}
    marker = ctx.unique_name("sim2real-xrg-region-")

    launched: dict[str, list[str]] = {}

    def _terminate_net() -> None:
        for region, ids in launched.items():
            ec2 = clients[region]
            try:
                ec2.terminate_instances(InstanceIds=ids)
                ec2.get_waiter("instance_terminated").wait(
                    InstanceIds=ids,
                    WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
                )
            except ClientError as exc:
                if _code(exc) != "InvalidInstanceID.NotFound":
                    raise

    ctx.on_cleanup(_terminate_net)

    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        count = _LAUNCH_COUNTS[region]
        azs = _offered_azs(ec2, instance_type)
        assert len(azs) > 0, f"no availability zone in {region!r} offers {instance_type}"
        # The run's shared network is used deliberately: the VPC-per-region quota is unraised in the
        # pool, and a check that creates its own VPC per region would consume it for no assertion.
        network = ctx.network(region).subnets
        subnets = [network[az] for az in azs if az in network]
        assert len(subnets) > 0, (
            f"{region} has no shared-network subnet in an {instance_type}-offering zone {azs!r}"
        )
        run_out = ec2.run_instances(
            ImageId=_latest_al2023(ec2), InstanceType=instance_type,
            MinCount=count, MaxCount=count, SubnetId=subnets[0],
            TagSpecifications=[{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real-xrg-marker", "Value": marker}]}],
        )
        ids = sorted(i["InstanceId"] for i in run_out["Instances"])
        assert len(ids) == count, (
            f"{region} RunInstances with MinCount=MaxCount={count} returned {len(ids)} instance "
            f"id(s): {ids!r}"
        )
        launched[region] = ids

    all_ids = [i for ids in launched.values() for i in ids]
    assert len(set(all_ids)) == len(all_ids), (
        f"the per-region launches did not mint distinct ids: {launched!r}"
    )

    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        ec2.get_waiter("instance_running").wait(
            InstanceIds=launched[region],
            WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
        )

    # Each instance really is placed in the region that reported it, by AZ prefix.
    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        for iid in launched[region]:
            az = ec2.describe_instances(InstanceIds=[iid])[
                "Reservations"][0]["Instances"][0]["Placement"]["AvailabilityZone"]
            assert az.startswith(region), (
                f"{region} reports instance {iid!r} placed in availability zone {az!r}, which is "
                f"not in that region"
            )

    # The initial claim: two different nonzero per-region counts, by identity and not just by count.
    before = _region_running(clients, marker)
    for region in _REGIONS:
        assert before[region] == launched[region], (
            f"{region} reports running instances {before[region]!r} for marker {marker!r}, "
            f"expected exactly its own {launched[region]!r}; a coincidentally-right COUNT with the "
            f"wrong IDENTITY set is still the merged-store failure this check exists for"
        )
    assert {r: len(before[r]) for r in _REGIONS} == _LAUNCH_COUNTS, (
        f"per-region running counts are { {r: len(before[r]) for r in _REGIONS}!r}, expected "
        f"{_LAUNCH_COUNTS!r}; equal counts in both regions is the merged-store failure this check "
        f"exists for"
    )

    # The state transition: terminate one instance from the heavier region only, then recount. A
    # count that is a shared global total moves in BOTH regions; a count frozen at launch moves in
    # NEITHER. Only the terminated region's count may change, and only downward by one.
    heavier = max(_LAUNCH_COUNTS, key=_LAUNCH_COUNTS.get)
    lighter = next(r for r in _REGIONS if r != heavier)
    terminated_id, survivor_id = launched[heavier][0], launched[heavier][1]
    clients[heavier].terminate_instances(InstanceIds=[terminated_id])
    clients[heavier].get_waiter("instance_terminated").wait(
        InstanceIds=[terminated_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    after = _region_running(clients, marker)
    assert after[heavier] == [survivor_id], (
        f"after terminating {terminated_id!r}, {heavier} reports running instances "
        f"{after[heavier]!r}, expected only the survivor {[survivor_id]!r}"
    )
    assert after[lighter] == launched[lighter], (
        f"{lighter} reports running instances {after[lighter]!r} after an unrelated termination in "
        f"{heavier!r}; expected its own set unchanged at {launched[lighter]!r} — a move here means "
        f"the two regions share one counter"
    )
    assert terminated_id not in after[heavier] and terminated_id not in after[lighter], (
        f"terminated instance {terminated_id!r} still appears in a running-state query: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
