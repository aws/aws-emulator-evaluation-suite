"""albos-unhealthy-host-alarm-round-trips-the-alb-full-name-dimensions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-unhealthy-host-alarm-round-trips-the-alb-full-name-dimensions"
GROUP = "metrics-and-alarms"
SERVICES = ['cloudwatch', 'ec2', 'elbv2']


@tags("axis:happy-path", "cap:c1", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """An alarm built on the dimension values an ALB's metrics actually carry (the ARN suffixes
    app/<name>/<id>, targetgroup/<name>/<id>) reads back with those dimensions, the breaching
    missing-data policy and a plain Maximum statistic, with no ExtendedStatistic/Unit/DatapointsToAlarm leaked in."""
    est = _routed_estate(ctx)
    cw = ctx.client("cloudwatch")
    lb_full, tg_full = _full_names(est["lb"]["LoadBalancerArn"], est["dash"]["TargetGroupArn"])
    assert lb_full == f"app/{est['lb']['LoadBalancerName']}/" + lb_full.rsplit("/", 1)[1], (
        f"the ALB ARN suffix should be app/<name>/<id>, got {lb_full!r}"
    )
    assert tg_full.startswith(f"targetgroup/{est['dash']['TargetGroupName']}/"), (
        f"the target group ARN suffix should be targetgroup/<name>/<id>, got {tg_full!r}"
    )
    name = ctx.unique_name("sim2real-albos-") + "-unhealthy-hosts"
    ctx.on_cleanup(lambda: _drop_alarm(cw, name))
    dims = [{"Name": "TargetGroup", "Value": tg_full}, {"Name": "LoadBalancer", "Value": lb_full}]
    cw.put_metric_alarm(AlarmName=name, Namespace="AWS/ApplicationELB", MetricName="UnHealthyHostCount",
                        Dimensions=dims, Statistic="Maximum", Period=60, EvaluationPeriods=2,
                        Threshold=0, ComparisonOperator="GreaterThanThreshold", TreatMissingData="breaching")
    a = _alarm(cw, name)
    got = {k: a.get(k) for k in ("Namespace", "MetricName", "Statistic", "Period", "EvaluationPeriods",
                                  "Threshold", "ComparisonOperator", "TreatMissingData")}
    want = {"Namespace": "AWS/ApplicationELB", "MetricName": "UnHealthyHostCount", "Statistic": "Maximum",
            "Period": 60, "EvaluationPeriods": 2, "Threshold": 0.0,
            "ComparisonOperator": "GreaterThanThreshold", "TreatMissingData": "breaching"}
    assert got == want, f"the alarm reads back {got!r}, declared {want!r}"
    assert sorted((d["Name"], d["Value"]) for d in a["Dimensions"]) == sorted(
        (d["Name"], d["Value"]) for d in dims), f"dimensions read {a['Dimensions']!r}, declared {dims!r}"
    leaked = [k for k in ("ExtendedStatistic", "Unit", "DatapointsToAlarm") if k in a]
    assert leaked == [], f"keys never declared must stay absent, the alarm carries {leaked!r}: {a!r}"


def _alarm(cw, name):
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


def _drop_alarm(cw, name):
    cw.delete_alarms(AlarmNames=[name])


def _full_names(lb_arn, tg_arn):
    """The ALB metric dimensions are the ARN suffixes: app/<name>/<id> and targetgroup/<name>/<id>."""
    return lb_arn.split(":loadbalancer/", 1)[1], tg_arn.rsplit(":", 1)[1]


def _routed_estate(ctx):
    """An internal ALB with no OpenSearch domain behind it, dashboards group by default action,
    API group by the priority-10 path rule, both holding the stale pair; plus an unrouted twin."""
    vpc, subnets = _network(ctx)
    sg = _security_group(ctx, vpc)  # before the groups: LIFO frees groups, then the SG
    elb = ctx.client("elbv2")
    dash = _target_group(ctx, vpc, "/_cluster/health")
    api = _target_group(ctx, vpc, "/")
    twin = _target_group(ctx, vpc, "/_cluster/health")
    lb = _load_balancer(ctx, subnets[1:], sg)
    for tg in (dash, api, twin):
        elb.register_targets(TargetGroupArn=tg["TargetGroupArn"],
                             Targets=[{"Id": ip, "Port": 443} for ip in _STALE_IPS])
    listener = elb.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Port=80, Protocol="HTTP",
                                   DefaultActions=_forward(dash["TargetGroupArn"]))["Listeners"][0]
    elb.create_rule(ListenerArn=listener["ListenerArn"], Priority=10,
                    Actions=_forward(api["TargetGroupArn"]),
                    Conditions=[{"Field": "path-pattern", "Values": ["/_cat/*", "/_cluster/*", "/_nodes/*"]}])
    return {"vpc": vpc, "lb": lb, "dash": dash, "api": api, "twin": twin}


#: The two addresses the check pins into both target groups: the domain's ENIs before a
#: blue/green deployment rotated them. Inside the VPC CIDR, attached to nothing.
_STALE_IPS = ("10.80.4.37", "10.80.8.112")
#: The target groups' health check.
_HEALTH = {
    "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTPS", "HealthCheckPort": "443",
    "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 3, "Matcher": {"HttpCode": "200,301,302"},
}
#: The subnets that hold the stale addresses: 10.80.4.37 in the second AZ's /22,
#: 10.80.8.112 in the first private /22. The ALB lands in the two private /22s.
_LAYOUT = (("10.80.4.0/22", 1), ("10.80.8.0/22", 0), ("10.80.12.0/22", 1))


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _teardown(fn, what, gone, timeout_s=600.0):
    """Retry ONE teardown while its dependency (an ENI the ALB or a domain is still releasing)
    refuses it; raises when the deadline passes without converging."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what} teardown still failing after {timeout_s}s: {code}: {exc}") from exc
        time.sleep(10)


def _tag_spec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx):
    """Own VPC on a fixed CIDR with fixed /22s; never the default VPC. No NAT, no IGW:
    the estate is internal, and nothing here needs egress."""
    ec2 = ctx.client("ec2")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"an internal ALB needs two AZs, the region offers {azs!r}"
    name = ctx.unique_name("sim2real-albos-")
    vpc = ec2.create_vpc(CidrBlock="10.80.0.0/16", TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     ("InvalidVpcID.NotFound",)))
    subnets = []
    for cidr, i in _LAYOUT:
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=azs[i],
                                TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _teardown(lambda: ec2.delete_subnet(SubnetId=s), f"subnet {s}",
                                               ("InvalidSubnetID.NotFound",)))
        subnets.append(sid)
    return vpc, subnets


def _security_group(ctx, vpc):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-albos-sg-")
    sg = ec2.create_security_group(GroupName=name, Description="internal ALB", VpcId=vpc,
                                   TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     ("InvalidGroup.NotFound",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": "10.80.0.0/16", "Description": "HTTP from the VPC"}]}])
    return sg


def _target_group(ctx, vpc, path, **extra):
    """An IP-type HTTPS:443 target group with the `_HEALTH` check on `path`. Measured: a
    group the deleted ALB's listener routed to can refuse DeleteTargetGroup with ResourceInUse for
    more than 5 min after DescribeLoadBalancers stops answering, hence the long retry."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    tg = elb.create_target_group(Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip",
                                 HealthCheckPath=path, **_HEALTH, **extra,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", ("TargetGroupNotFound",), 900))
    return tg


def _load_balancer(ctx, subnets, sg):
    """An internal ALB across the two private /22s. Its delete is polled to absence, so the SG
    and subnet teardowns registered before it run against released ENIs."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
                                  Type="application", IpAddressType="ipv4",
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _drop():
        elb.delete_load_balancer(LoadBalancerArn=arn)
        _poll(lambda: _code(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])),
              lambda c: c == "LoadBalancerNotFound", timeout_s=300, interval_s=5,
              description=f"load balancer {arn} deleted")

    ctx.on_cleanup(_drop)
    return lb


def _forward(arn):
    return [{"Type": "forward", "TargetGroupArn": arn}]


def _health(elb, tg_arn):
    """{ip: (state, reason)} for every registered target."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
