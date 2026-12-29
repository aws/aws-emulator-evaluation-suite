"""include-anomaly-detection-reports-each-target-of-a-served-group."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "include-anomaly-detection-reports-each-target-of-a-served-group"
GROUP = "target-health"
SERVICES = ["elbv2"]

_VPC_CIDR = "10.88.0.0/16"
_SUBNET_CIDRS = ("10.88.10.0/24", "10.88.11.0/24")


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


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete a subnet, waiting out the balancer's network interfaces that are still being released."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _delete_balancer(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


def _deadline(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(budget_s, left - 120.0))


def _describe(elbv2, tg_arn: str, **extra) -> dict:
    rows = elbv2.describe_target_health(TargetGroupArn=tg_arn, **extra)["TargetHealthDescriptions"]
    return {r["Target"]["Id"]: r for r in rows}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a target group an Application Load Balancer serves with anomaly mitigation on, Include=AnomalyDetection
    and Include=All add the anomaly detection result to every target, and a plain read carries none.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-target-group-attributes.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-anomdt-")
    short = name[-30:].strip("-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"an Application Load Balancer needs two zones; the region offers {zones!r}"
    subnet_ids = []
    for zone, cidr in zip(zones[:2], _SUBNET_CIDRS):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone, TagSpecifications=_tagspec("subnet", name)
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_subnet(ec2, s))
        subnet_ids.append(sid)

    tg_arn = elbv2.create_target_group(
        Name=short, Protocol="HTTP", Port=80, VpcId=vpc_id, TargetType="ip",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda a=tg_arn: elbv2.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound"))
    elbv2.modify_target_group_attributes(TargetGroupArn=tg_arn, Attributes=[
        {"Key": "load_balancing.algorithm.type", "Value": "weighted_random"},
        {"Key": "load_balancing.algorithm.anomaly_mitigation", "Value": "on"},
    ])
    until = _deadline(ctx, budget_s=60.0)
    while True:
        attrs = {
            a["Key"]: a["Value"]
            for a in elbv2.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]
        }
        mitigation = attrs.get("load_balancing.algorithm.anomaly_mitigation")
        if mitigation == "on":
            break
        assert time.monotonic() < until, f"anomaly mitigation reads back as {mitigation!r}, not 'on'"
        time.sleep(2)

    lb_arn = elbv2.create_load_balancer(
        Name=short, Type="application", Scheme="internal", Subnets=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": name}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda a=lb_arn: _delete_balancer(elbv2, a), "LoadBalancerNotFound"))

    until, pause = _deadline(ctx, budget_s=600.0), 2.0
    while True:
        state = elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]
        if state["Code"] == "active":
            break
        assert state["Code"] == "provisioning", f"the load balancer left provisioning as {state!r}"
        assert time.monotonic() < until, f"the load balancer is still {state!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)

    listener_arn = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda a=listener_arn: elbv2.delete_listener(ListenerArn=a), "ListenerNotFound"))

    hosts = [str(h) for h in ipaddress.ip_network(_SUBNET_CIDRS[0]).hosts()]
    ips = {hosts[50], hosts[51]}
    targets = [{"Id": ip, "Port": 80} for ip in sorted(ips)]
    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=targets)
    ctx.on_cleanup(_teardown(
        lambda a=tg_arn, t=list(targets): elbv2.deregister_targets(TargetGroupArn=a, Targets=t), "TargetGroupNotFound"
    ))

    until, pause = _deadline(ctx, budget_s=180.0), 2.0
    while True:
        plain = _describe(elbv2, tg_arn)
        states = {ip: d["TargetHealth"].get("State") for ip, d in plain.items()}
        if set(states) == ips and "unused" not in states.values():
            break
        assert time.monotonic() < until, f"the registered targets never came into use: {states!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)

    carrying = sorted(ip for ip, d in plain.items() if "AnomalyDetection" in d)
    assert carrying == [], f"a read without Include carried anomaly detection for {carrying!r}"

    for option in ("AnomalyDetection", "All"):
        rows = _describe(elbv2, tg_arn, Include=[option])
        assert set(rows) == ips, f"Include={option} listed targets {sorted(rows)!r}, expected {sorted(ips)!r}"
        for ip, desc in sorted(rows.items()):
            assert desc.get("AnomalyDetection") == {"Result": "normal", "MitigationInEffect": "no"}, (
                f"Include={option} reports anomaly detection {desc.get('AnomalyDetection')!r} for target {ip}, "
                "expected Result normal with no mitigation in effect"
            )
            assert desc["TargetHealth"].get("State") != "unused", (
                f"Include={option} shows target {ip} as {desc['TargetHealth']!r} although the listener serves it"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
