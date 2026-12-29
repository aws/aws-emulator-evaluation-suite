"""nlb-deregistered-target-reads-draining-for-the-delay-then-unused-not-registered."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nlb-deregistered-target-reads-draining-for-the-delay-then-unused-not-registered"
GROUP = "target-health"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.79.0.0/16"
_LB_CIDR = "10.79.30.0/24"
_TARGET_CIDR = "10.79.31.0/24"
_TARGET_IP = "10.79.31.120"
_PORT = 7443
_DELAY_S = 60
_SLACK_S = 5
# Load balancer provisioning and the first health checks can take many minutes.
_HEALTH_WAIT_S = 1200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _end(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 240.0))


def _delete_subnet(ctx, ec2, subnet_id: str) -> None:
    """Wait for the load balancer's interfaces to leave the subnet, then delete it."""
    end = _end(ctx, 600.0)
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]:
        if time.monotonic() > end:
            raise AssertionError(f"network interfaces still hold subnet {subnet_id}")
        time.sleep(2)
    ec2.delete_subnet(SubnetId=subnet_id)


def _delete_lb(elb, arn: str) -> None:
    elb.delete_load_balancer(LoadBalancerArn=arn)
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _network(ctx, ec2, name: str) -> tuple:
    """A VPC with a load balancer subnet and a target subnet in one Availability Zone."""
    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"])
    assert zones, "the Region reports no available Availability Zone"
    subnets = []
    for cidr in (_LB_CIDR, _TARGET_CIDR):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zones[0],
            TagSpecifications=_tag_spec("subnet", name),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _delete_subnet(ctx, ec2, s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return vpc_id, subnets[0]


def _health(elb, tg_arn: str) -> dict:
    rows = elb.describe_target_health(
        TargetGroupArn=tg_arn, Targets=[{"Id": _TARGET_IP, "Port": _PORT}],
    )["TargetHealthDescriptions"]
    assert len(rows) == 1, f"DescribeTargetHealth for one target returned {rows!r}"
    return rows[0]["TargetHealth"]


def _listed_ids(elb, tg_arn: str) -> list:
    rows = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return sorted((r["Target"]["Id"], r["Target"].get("Port")) for r in rows)


# timing:real-time — retention: 60 s https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html
@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A deregistered Network Load Balancer target with no connections still reads draining
    (Target.DeregistrationInProgress) until the deregistration delay ends, then unused.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-nlbdr-")
    vpc_id, lb_subnet = _network(ctx, ec2, name)

    tg_arn = elb.create_target_group(
        Name=name, Protocol="TCP", Port=_PORT, VpcId=vpc_id, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckIntervalSeconds=10, HealthCheckTimeoutSeconds=5,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    elb.modify_target_group_attributes(TargetGroupArn=tg_arn, Attributes=[
        {"Key": "deregistration_delay.timeout_seconds", "Value": str(_DELAY_S)}])
    stored = {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=tg_arn)["Attributes"]}
    assert stored.get("deregistration_delay.timeout_seconds") == str(_DELAY_S), (
        f"the delay attribute reads {stored.get('deregistration_delay.timeout_seconds')!r}")

    lb_arn = elb.create_load_balancer(
        Name=name, Type="network", Scheme="internal", Subnets=[lb_subnet],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda a=lb_arn: _delete_lb(elb, a), "LoadBalancerNotFound"))
    elb.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="TCP", Port=_PORT,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda a=listener_arn: elb.delete_listener(ListenerArn=a),
                             "ListenerNotFound"))
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": _TARGET_IP, "Port": _PORT}])

    # Nothing answers on the target address: once it is unhealthy no connection can exist,
    # so the deregistration has nothing in flight to wait for.
    end = _end(ctx, _HEALTH_WAIT_S)
    while _health(elb, tg_arn).get("State") != "unhealthy":
        if time.monotonic() > end:
            raise AssertionError("the target never failed its health checks")
        time.sleep(2)

    elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": _TARGET_IP, "Port": _PORT}])
    started = time.monotonic()

    end = _end(ctx, _DELAY_S + 240.0)
    drained = []
    while True:
        health = _health(elb, tg_arn)
        if health.get("State") not in ("unhealthy", "draining"):
            break
        drained.append((round(time.monotonic() - started, 1), health))
        if time.monotonic() > end:
            raise AssertionError(f"the target was still draining: {drained[-2:]!r}")
        time.sleep(2)
    left_after = time.monotonic() - started

    assert any(h.get("State") == "draining" for _, h in drained), (
        f"the deregistered target never read draining before {health!r}")
    for at, h in drained:
        if h.get("State") == "draining":
            assert (h.get("Reason"), h.get("Description")) == (
                "Target.DeregistrationInProgress", "Target deregistration is in progress"), (
                f"{at} s after deregistration the draining target read {h!r}")
    assert (health.get("State"), health.get("Reason"), health.get("Description")) == (
        "unused", "Target.NotRegistered", "Target is not registered to the target group"), (
        f"after draining the target read {health!r}, expected unused / Target.NotRegistered")
    # elapsed-bound: a lower bound only; the delay is the documented time the state is held.
    assert left_after >= _DELAY_S - _SLACK_S, (
        f"the target stopped draining {left_after:.1f} s after deregistration, before the "
        f"{_DELAY_S} s deregistration delay")

    # The group listing no longer holds the target once it reads unused.
    listed = _listed_ids(elb, tg_arn)
    assert (_TARGET_IP, _PORT) not in listed, (
        f"the group still lists the deregistered target after draining: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
