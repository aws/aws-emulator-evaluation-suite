"""gateway-load-balancer-target-reads-initial-with-registration-reasons-before-unhealthy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-load-balancer-target-reads-initial-with-registration-reasons-before-unhealthy"
GROUP = "target-health"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.76.0.0/16"
_LB_CIDR = "10.76.20.0/24"
_TARGET_CIDR = "10.76.21.0/24"
_APPLIANCE_IP = "10.76.21.90"
_INITIAL = {
    "Elb.RegistrationInProgress": "Target registration is in progress",
    "Elb.InitialHealthChecking": "Initial health checks in progress",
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
    """A VPC with an appliance-facing subnet for the load balancer and one for the target."""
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
        TargetGroupArn=tg_arn, Targets=[{"Id": _APPLIANCE_IP}],
    )["TargetHealthDescriptions"]
    assert len(rows) == 1, f"DescribeTargetHealth for one target returned {rows!r}"
    return rows[0]["TargetHealth"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A target registered behind a Gateway Load Balancer reads only initial, with reason
    Elb.RegistrationInProgress then Elb.InitialHealthChecking, until health checks fail it.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/health-checks.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-gwlbh-")
    vpc_id, lb_subnet = _network(ctx, ec2, name)

    tg_arn = elb.create_target_group(
        Name=name, Protocol="GENEVE", Port=6081, VpcId=vpc_id, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckPort="80", HealthCheckIntervalSeconds=10,
        HealthCheckTimeoutSeconds=5, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))

    lb_arn = elb.create_load_balancer(
        Name=name, Type="gateway", Subnets=[lb_subnet],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda a=lb_arn: _delete_lb(elb, a), "LoadBalancerNotFound"))
    elb.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda a=listener_arn: elb.delete_listener(ListenerArn=a),
                             "ListenerNotFound"))

    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": _APPLIANCE_IP}])

    # Nothing listens on the appliance address, so health checking ends in unhealthy;
    # every read before that is graded, and both initial reasons must be seen in order.
    end = _end(ctx, _HEALTH_WAIT_S)
    reads = []
    while True:
        health = _health(elb, tg_arn)
        reads.append(health)
        if health.get("State") == "unhealthy":
            break
        if time.monotonic() > end:
            raise AssertionError(f"the target never failed its health checks: {reads[-3:]!r}")
        time.sleep(2)

    # No host holds the appliance address, so the TCP health check times out.
    final = reads[-1]
    assert (final.get("Reason"), final.get("Description")) == (
        "Target.Timeout", "Connection to target timed out"), f"the unhealthy target read {final!r}"

    before = reads[:-1]
    for health in before:
        reason = health.get("Reason")
        assert health.get("State") == "initial" and reason in _INITIAL, (
            f"before failing its health checks the target read {health!r}; "
            f"expected initial with one of {sorted(_INITIAL)!r}")
        assert health.get("Description") == _INITIAL[reason], (
            f"reason {reason!r} came with description {health.get('Description')!r}")
    reasons = [h["Reason"] for h in before]
    assert "Elb.RegistrationInProgress" in reasons and "Elb.InitialHealthChecking" in reasons, (
        f"before failing its health checks the target did not report both initial reasons: "
        f"{reasons!r}")
    first_check = reasons.index("Elb.InitialHealthChecking")
    assert reasons.index("Elb.RegistrationInProgress") < first_check, (
        f"health checking was reported before registration: {reasons!r}")
    late = [r for r in reasons[first_check:] if r == "Elb.RegistrationInProgress"]
    assert not late, f"registration was reported again after health checking began: {reasons!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
