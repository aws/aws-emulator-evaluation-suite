"""nlb-target-reports-administrative-override-only-while-in-service."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nlb-target-reports-administrative-override-only-while-in-service"
GROUP = "target-health"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.73.0.0/16"
_LB_CIDR = "10.73.8.0/24"
_TARGET_CIDR = "10.73.9.0/24"
_TARGET_IP = "10.73.9.77"
_PORT = 8443
_NO_OVERRIDE = {
    "State": "no_override",
    "Reason": "AdministrativeOverride.NoOverride",
    "Description": "No override is currently active on target",
}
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
    return rows[0]


def _until(ctx, read, done, what: str, cap: float) -> list:
    """Every value ``read()`` returns until ``done(value)``; raises when the time runs out."""
    end = _end(ctx, cap)
    seen = []
    while True:
        value = read()
        seen.append(value)
        if done(value):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; the last reads were {seen[-3:]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Network Load Balancer target reports AdministrativeOverride no_override beside its health
    while in service (initial, unhealthy), and none while unused or draining.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/zonal-shift.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-nlbov-")
    vpc_id, lb_subnet = _network(ctx, ec2, name)

    tg_arn = elb.create_target_group(
        Name=name, Protocol="TCP", Port=_PORT, VpcId=vpc_id, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckIntervalSeconds=10, HealthCheckTimeoutSeconds=5,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": _TARGET_IP, "Port": _PORT}])

    # The group is not yet used by a load balancer: the target reads unused and belongs
    # to no Network Load Balancer, so it carries no override status.
    idle = _until(ctx, lambda: _health(elb, tg_arn),
                  lambda r: r["TargetHealth"].get("Reason") == "Target.NotInUse",
                  "the registered target reading as not in use", 60.0)[-1]
    assert idle["TargetHealth"]["State"] == "unused", f"an idle target read {idle!r}"
    assert "AdministrativeOverride" not in idle, (
        f"a target of a group no load balancer uses reported an override: {idle!r}")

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

    # Nothing answers on the target address, so its health checks end in unhealthy.
    reads = _until(ctx, lambda: _health(elb, tg_arn),
                   lambda r: r["TargetHealth"].get("State") == "unhealthy",
                   "the target failing its health checks", _HEALTH_WAIT_S)
    sick = reads[-1]["TargetHealth"]
    assert sick.get("Reason") == "Target.FailedHealthChecks", f"the unhealthy target read {sick!r}"
    # A read taken before the listener reaches the group may still say unused.
    for row in reads:
        want = None if row["TargetHealth"].get("State") == "unused" else _NO_OVERRIDE
        assert row.get("AdministrativeOverride") == want, (
            f"with health {row['TargetHealth']!r} the override read "
            f"{row.get('AdministrativeOverride')!r}, expected {want!r}")

    elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": _TARGET_IP, "Port": _PORT}])
    leaving = _until(ctx, lambda: _health(elb, tg_arn),
                     lambda r: r["TargetHealth"].get("State") == "draining",
                     "the deregistered target reading draining", 60.0)[-1]
    assert leaving["TargetHealth"].get("Reason") == "Target.DeregistrationInProgress", (
        f"the draining target read {leaving['TargetHealth']!r}")
    assert "AdministrativeOverride" not in leaving, (
        f"a draining target reported an override: {leaving!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
