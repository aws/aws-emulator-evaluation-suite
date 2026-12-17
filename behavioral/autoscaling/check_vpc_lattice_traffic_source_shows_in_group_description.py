"""vpc-lattice-traffic-source-shows-in-group-description."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-lattice-traffic-source-shows-in-group-description"
GROUP = "traffic-sources"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LATTICE = "vpc-lattice"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_until(read, ready, what: str, *, budget_s: float = 240.0):
    """Return ``read()`` once ``ready`` holds for it; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name!r} returned {len(groups)} groups"
    return groups[0]


def _delete_group(asg, name: str) -> None:
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of group {name}",
        budget_s=600.0,
    )


def _delete_lattice_group(lattice, tg_id: str) -> None:
    lattice.delete_target_group(targetGroupIdentifier=tg_id)
    _wait_until(
        lambda: [
            t["id"]
            for page in lattice.get_paginator("list_target_groups").paginate()
            for t in page["items"]
            if t["id"] == tg_id
        ],
        lambda found: found == [],
        f"deletion of lattice target group {tg_id}",
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC Lattice target group attached as a traffic source appears in the group's own
    TrafficSources with type vpc-lattice, stays out of the elbv2-only TargetGroupARNs, and leaves
    the group's TrafficSources once detached.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    lattice = ctx.client("vpc-lattice")
    net = ctx.network()
    zone = net.availability_zones[0]

    tg_name = ctx.unique_name("sim2real-lat-tg-").lower()[:128]
    tg = lattice.create_target_group(
        name=tg_name,
        type="INSTANCE",
        config={"port": 80, "protocol": "HTTP", "vpcIdentifier": net.vpc_id},
        tags={"sim2real": CHECK},
    )
    tg_id, tg_arn = tg["id"], tg["arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_lattice_group(lattice, tg_id), "ResourceNotFoundException"))
    # A target group accepts an attachment only once its creation has completed.
    status = _wait_until(
        lambda: lattice.get_target_group(targetGroupIdentifier=tg_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        "the lattice target group finishing creation",
    )
    assert status == "ACTIVE", f"the lattice target group ended {status!r}, expected 'ACTIVE'"

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-lat-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group_name = ctx.unique_name("sim2real-lat-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group_name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=net.subnets[zone],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_group(asg, group_name)))

    fresh = _group(asg, group_name)
    assert fresh.get("TrafficSources", []) == [], (
        f"a group created without traffic sources described {fresh.get('TrafficSources')!r}"
    )

    asg.attach_traffic_sources(
        AutoScalingGroupName=group_name,
        TrafficSources=[{"Identifier": tg_arn, "Type": _LATTICE}],
    )

    attached = _wait_until(
        lambda: _group(asg, group_name),
        lambda g: g.get("TrafficSources"),
        "the attached lattice target group appearing in TrafficSources",
    )
    sources = [(s["Identifier"], s["Type"]) for s in attached["TrafficSources"]]
    assert sources == [(tg_arn, _LATTICE)], (
        f"TrafficSources of the group were {sources!r}, expected only the lattice target group "
        f"with type {_LATTICE!r}"
    )
    assert attached.get("TargetGroupARNs", []) == [], (
        f"TargetGroupARNs lists elbv2 target groups only, yet held {attached.get('TargetGroupARNs')!r}"
    )

    by_type = asg.describe_traffic_sources(
        AutoScalingGroupName=group_name, TrafficSourceType=_LATTICE
    )["TrafficSources"]
    assert [s["Identifier"] for s in by_type] == [tg_arn], (
        f"DescribeTrafficSources filtered to {_LATTICE!r} returned "
        f"{[s.get('Identifier') for s in by_type]!r}, expected the attached target group"
    )
    elbv2_only = asg.describe_traffic_sources(
        AutoScalingGroupName=group_name, TrafficSourceType="elbv2"
    )["TrafficSources"]
    assert elbv2_only == [], f"filtering to elbv2 still returned {elbv2_only!r}"

    asg.detach_traffic_sources(
        AutoScalingGroupName=group_name,
        TrafficSources=[{"Identifier": tg_arn, "Type": _LATTICE}],
    )
    detached = _wait_until(
        lambda: _group(asg, group_name),
        lambda g: not g.get("TrafficSources"),
        "the detached lattice target group leaving TrafficSources",
    )
    assert detached.get("TrafficSources", []) == [], (
        f"TrafficSources after detach were {detached.get('TrafficSources')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
