"""describe-target-health-without-targets-reports-every-registered-target."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-target-health-without-targets-reports-every-registered-target"
GROUP = "target-health"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.4.0/24"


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


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    return zones[0]


def _until(read, done, what: str, ctx, budget_s: float = 90.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _by_id(descriptions: list) -> dict:
    return {d["Target"]["Id"]: d for d in descriptions}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTargetHealth with no Targets reports every registered target, with Targets only those named,
    and a named target that was never registered comes back unused with Target.NotRegistered.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeTargetHealth.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-dthall-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=_first_zone(ec2),
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    tg_name = name[-32:].strip("-")
    tg_arn = elbv2.create_target_group(
        Name=tg_name, Protocol="HTTP", Port=80, VpcId=vpc_id, TargetType="ip",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elbv2.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound"))

    hosts = [str(h) for h in ipaddress.ip_network(_SUBNET_CIDR).hosts()]
    first, second, third, never = hosts[20], hosts[21], hosts[22], hosts[23]
    registered = [{"Id": ip, "Port": 80} for ip in (first, second, third)]
    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=registered)
    ctx.on_cleanup(_teardown(
        lambda a=tg_arn, t=list(registered): elbv2.deregister_targets(TargetGroupArn=a, Targets=t),
        "TargetGroupNotFound",
    ))

    everything = _until(
        lambda: _by_id(elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]),
        lambda got: set(got) == {first, second, third},
        "an unfiltered DescribeTargetHealth listing the three registered targets", ctx,
    )
    for ip, desc in sorted(everything.items()):
        health = desc["TargetHealth"]
        assert (health.get("State"), health.get("Reason")) == ("unused", "Target.NotInUse"), (
            f"target {ip} in a group no load balancer uses reports {health!r}, expected unused/Target.NotInUse"
        )
        assert desc["Target"]["Port"] == 80, f"target {ip} reports port {desc['Target'].get('Port')!r}, not 80"

    named = elbv2.describe_target_health(
        TargetGroupArn=tg_arn, Targets=[{"Id": first, "Port": 80}, {"Id": third, "Port": 80}]
    )["TargetHealthDescriptions"]
    named_ids = sorted(d["Target"]["Id"] for d in named)
    assert named_ids == sorted([first, third]), (
        f"naming two of three registered targets returned {named_ids!r}, expected only those two"
    )

    stranger = elbv2.describe_target_health(TargetGroupArn=tg_arn, Targets=[{"Id": never, "Port": 80}])[
        "TargetHealthDescriptions"
    ]
    assert [d["Target"]["Id"] for d in stranger] == [never], (
        f"naming one unregistered target returned {[d['Target']['Id'] for d in stranger]!r}, expected just it"
    )
    stranger_health = stranger[0]["TargetHealth"]
    assert (stranger_health.get("State"), stranger_health.get("Reason")) == ("unused", "Target.NotRegistered"), (
        f"an unregistered target reports {stranger_health!r}, expected unused/Target.NotRegistered"
    )

    elbv2.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": second, "Port": 80}])
    remaining = _until(
        lambda: _by_id(elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]),
        lambda got: second not in got,
        "the deregistered target leaving the unfiltered listing", ctx,
    )
    assert set(remaining) == {first, third}, (
        f"after deregistering one target the unfiltered listing holds {sorted(remaining)!r}, expected the other two"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
