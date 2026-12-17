"""gateway-target-answering-health-port-turns-healthy-while-silent-address-stays-unhealthy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-answering-health-port-turns-healthy-while-silent-address-stays-unhealthy"
GROUP = "gateway-target-health"
SERVICES = ["ec2", "elbv2"]

_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.8.0/24"
# Addresses near the top of the subnet; the first one no interface holds is left silent.
_SILENT_CANDIDATES = [f"10.71.8.{n}" for n in range(250, 240, -1)]
_HC_PORT = 80
_SERVE = "#!/bin/bash\nnohup python3 -m http.server 80 --bind 0.0.0.0 >/dev/null 2>&1 &\n"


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


def _retry_dependency(fn, *, attempts: int = 10) -> None:
    """Run a delete, backing off while network interfaces the balancer held are still released."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _ec2_tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _poll(read, done, what: str, *, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _health(elb, tg_arn: str) -> dict:
    out = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {d["Target"]["Id"]: d for d in out}


def _delete_balancer(elb, arn: str) -> None:
    elb.delete_load_balancer(LoadBalancerArn=arn)
    deadline = time.monotonic() + 300
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("gateway load balancer still listed 300s after its delete")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _zone_for(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {instance_type!r}; offerings {sorted(offered)!r}"
    return usable[0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Gateway Load Balancer marks an IP target healthy only while it answers the TCP health port:
    a silent address stays unhealthy, and revoking then restoring the port flips the live one.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/health-checks.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-gwhc-")[:32]

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_ec2_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    zone = _zone_for(ec2, "t3.micro")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
                               TagSpecifications=_ec2_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)),
                             "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(GroupName=name, Description="sim2real gateway health target",
                                   VpcId=vpc, TagSpecifications=_ec2_tags("security-group", name)
                                   )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg)),
                             "InvalidGroup.NotFound"))
    health_in = [{"IpProtocol": "tcp", "FromPort": _HC_PORT, "ToPort": _HC_PORT,
                  "IpRanges": [{"CidrIp": _VPC_CIDR}]}]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=health_in)

    ami = ctx.client("ssm").get_parameter(Name=_AL2023)["Parameter"]["Value"]
    inst = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, UserData=_SERVE,
        SubnetId=subnet, SecurityGroupIds=[sg], TagSpecifications=_ec2_tags("instance", name),
    )["Instances"][0]
    instance_id, live_ip = inst["InstanceId"], inst["PrivateIpAddress"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    lb = elb.create_load_balancer(Name=name, Type="gateway", Subnets=[subnet],
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_balancer(elb, lb_arn), "LoadBalancerNotFound"))
    assert lb["Type"] == "gateway", f"created balancer has Type {lb['Type']!r}, expected 'gateway'"

    tg_arn = elb.create_target_group(
        Name=name, Protocol="GENEVE", Port=6081, VpcId=vpc, TargetType="ip",
        HealthCheckProtocol="TCP", HealthCheckPort=str(_HC_PORT), HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))

    _poll(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
          ["State"]["Code"], lambda s: s == "active", "balancer active", budget_s=600)

    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener),
                             "ListenerNotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    held = {a["PrivateIpAddress"] for eni in ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"]
        for a in eni["PrivateIpAddresses"]}
    silent_ip = next(ip for ip in _SILENT_CANDIDATES if ip not in held)
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": live_ip}, {"Id": silent_ip}])

    settled = _poll(
        lambda: _health(elb, tg_arn),
        lambda h: h.get(live_ip, {}).get("TargetHealth", {}).get("State") == "healthy"
        and h.get(silent_ip, {}).get("TargetHealth", {}).get("State") == "unhealthy",
        "live target healthy and silent target unhealthy", budget_s=900,
    )
    live, silent = settled[live_ip], settled[silent_ip]
    assert live["Target"]["Port"] == 6081, f"live target port {live['Target']['Port']!r}, not 6081"
    assert live["HealthCheckPort"] == str(_HC_PORT), (
        f"live target is checked on port {live['HealthCheckPort']!r}, expected {str(_HC_PORT)!r}")
    assert "Reason" not in live["TargetHealth"], (
        f"a healthy target carries a reason: {live['TargetHealth']!r}")
    # An unanswered TCP health check is reported as a timeout, not as a failed response.
    assert silent["TargetHealth"].get("Reason") == "Target.Timeout", (
        f"silent address health is {silent['TargetHealth']!r}, expected reason Target.Timeout")

    # Withdraw only the health port's ingress: the live target must go unhealthy, the silent one stays.
    rule_ids = [r["SecurityGroupRuleId"] for r in ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
        if not r["IsEgress"] and r.get("FromPort") == _HC_PORT]
    assert len(rule_ids) == 1, f"expected one health-port ingress rule, found {len(rule_ids)}"
    ec2.revoke_security_group_ingress(GroupId=sg, SecurityGroupRuleIds=rule_ids)
    blocked = _poll(
        lambda: _health(elb, tg_arn),
        lambda h: h[live_ip]["TargetHealth"]["State"] == "unhealthy",
        "live target unhealthy after its health port was blocked", budget_s=300,
    )
    assert blocked[live_ip]["TargetHealth"].get("Reason") == "Target.Timeout", (
        f"blocked target health is {blocked[live_ip]['TargetHealth']!r}, expected Target.Timeout")

    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=health_in)
    restored = _poll(
        lambda: _health(elb, tg_arn),
        lambda h: h[live_ip]["TargetHealth"]["State"] == "healthy",
        "live target healthy again after its health port was restored", budget_s=300,
    )
    assert restored[silent_ip]["TargetHealth"]["State"] == "unhealthy", (
        f"silent address became {restored[silent_ip]['TargetHealth']!r} with nothing answering")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
