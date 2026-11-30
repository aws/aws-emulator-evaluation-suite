"""asgdx-health-check-blocked-by-ingressless-sg-replaces-instances-until-subnet-admitted."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-health-check-blocked-by-ingressless-sg-replaces-instances-until-subnet-admitted"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2", "elbv2"]

#: The replacement loop needs NLB provisioning, a boot, the unhealthy threshold and a terminate;
#: real AWS lands it in minutes with an unbounded tail. Declared so the suite budget follows.
_REPLACE_DEADLINE_S = 900
_HEALTHY_DEADLINE_S = 600

@tags("axis:negative-delivery", "cap:c4", "concern:e2e", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ELB-health-checked group behind an ingress-less security group replaces its instance in
    a loop at constant desired capacity, and the loop stops -- the replacement converging to
    healthy, on the traffic port, in both ELB and ASG views -- once the NLB subnet is admitted."""
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asgdx-loop-")
    short = tok[-12:]
    net = _network(ctx, tok)
    sg = _bare_sg(ctx, net["vpc"], tok)
    lt = _launch_template(ctx, tok, sg, user_data=USER_DATA)
    tg = _target_group(ctx, net["vpc"], f"s2r-loop-{short}", HealthCheckIntervalSeconds=10,
                       HealthCheckTimeoutSeconds=6, UnhealthyThresholdCount=2)
    # No connection draining: a terminated instance is deregistered at once, so neither the loop
    # nor the teardown waits out the 300 s default.
    elbv2.modify_target_group_attributes(TargetGroupArn=tg, Attributes=[
        {"Key": "deregistration_delay.timeout_seconds", "Value": "0"}])
    nlb = _internal_nlb(ctx, f"s2r-loop-{short}", net["subnet"], tg)
    name = _asg(ctx, tok, lt, net["subnet"], MinSize=1, MaxSize=1, DesiredCapacity=1,
                HealthCheckType="ELB", HealthCheckGracePeriod=0, TargetGroupARNs=[tg])

    state = _poll(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[nlb])["LoadBalancers"][0]["State"]["Code"],
                  lambda s: s in ("active", "failed"), timeout_s=_REPLACE_DEADLINE_S, interval_s=10.0,
                  description=f"nlb {nlb} provisioned")
    assert state == "active", f"internal NLB reached {state!r}, not 'active'"

    first = _poll(lambda: [i["InstanceId"] for i in _group(ctx, name)["Instances"]],
                  lambda ids: len(ids) == 1, timeout_s=300.0, interval_s=5.0,
                  description=f"{name} launched its first instance")[0]

    # The durable record of the loop: the first instance leaves the group and EC2 terminates it,
    # a DIFFERENT instance takes its place, and the desired capacity was never touched.
    def _replaced() -> dict:
        g = _group(ctx, name)
        ids = [i["InstanceId"] for i in g["Instances"]]
        st = ec2.describe_instances(InstanceIds=[first])["Reservations"][0]["Instances"][0]["State"]["Name"]
        return {"ids": ids, "first_state": st, "desired": g["DesiredCapacity"]}

    seen = _poll(_replaced, lambda r: first not in r["ids"] and r["first_state"] in ("shutting-down", "terminated")
                 and any(i != first for i in r["ids"]),
                 timeout_s=_REPLACE_DEADLINE_S, interval_s=10.0,
                 description=f"{name} replaced {first} after failed health checks")
    assert seen["desired"] == 1, f"DesiredCapacity moved to {seen['desired']!r}; the replacement must not be a scale-in"
    activities = ctx.client("autoscaling").describe_scaling_activities(AutoScalingGroupName=name)["Activities"]
    terminated = [a for a in activities if first in a.get("Description", "") and a["Description"].startswith("Terminating")]
    assert len(terminated) == 1, (
        f"expected exactly one terminate activity for {first}, scaling activities were "
        f"{[a.get('Description') for a in activities]!r}"
    )

    # Positive control and the fix: admit the NLB subnet on the health-check port. Now the
    # current instance must go healthy in BOTH views -- ELB target health and the group's own.
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 4000, "ToPort": 4000,
        "IpRanges": [{"CidrIp": SUBNET_CIDR}]}])

    def _healthy_member() -> list[str]:
        members = {i["InstanceId"]: i for i in _group(ctx, name)["Instances"]}
        th = elbv2.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
        return [d["Target"]["Id"] for d in th
                if d["TargetHealth"]["State"] == "healthy" and d["Target"]["Id"] in members
                and members[d["Target"]["Id"]]["LifecycleState"] == "InService"
                and members[d["Target"]["Id"]]["HealthStatus"] == "Healthy"]

    healthy = _poll(_healthy_member, lambda h: len(h) == 1, timeout_s=_HEALTHY_DEADLINE_S, interval_s=10.0,
                    description=f"{name}'s instance healthy once {SUBNET_CIDR} is admitted on port 4000")
    assert healthy[0] != first, f"the healthy instance {healthy[0]!r} is the one that was terminated"
    # Unpinned: a request naming a Port echoes it back even for a target not registered on it.
    th = elbv2.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
    ports = [d["Target"]["Port"] for d in th if d["Target"]["Id"] == healthy[0]]
    assert ports == [TRAFFIC_PORT], (
        f"the group registered its instance on port(s) {ports!r}, not the traffic port {TRAFFIC_PORT}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise otherwise -- a failed
    delete must fail the check, never pass as clean."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise RuntimeError(f"{what}: {code}: {exc}") from exc


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


#: The scenario's helper network: a /16 VPC whose single /23 subnet hosts the NLB, the ASG's
#: instances, and therefore the CIDR the health-check fix must admit.
VPC_CIDR = "172.25.0.0/16"
SUBNET_CIDR = "172.25.0.0/23"


def _network(ctx, tok: str) -> dict:
    """A fresh VPC + one /23 subnet in an AZ that offers t3.micro; no IGW, no NAT (nothing here
    needs egress: the instances serve a local responder and the NLB is internal)."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidVpcID.NotFound",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offers)
    assert azs, f"no AZ in {ctx.region!r} offers t3.micro: {offers!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=azs[0],
                               TagSpecifications=_tag_spec("subnet", tok))["Subnet"]["SubnetId"]
    # The NLB's ENIs outlive DeleteLoadBalancer by minutes, so the subnet delete retries on them.
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidSubnetID.NotFound",)))
    return {"vpc": vpc, "subnet": subnet, "az": azs[0]}


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule: the scenario's fault, constructed."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real asg diagnosis helper sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidGroup.NotFound",)))
    return sg


def _ami(ctx) -> str:
    name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    return ctx.client("ssm").get_parameter(Name=name)["Parameter"]["Value"]


#: A responder that answers 200 on the health-check path and 404 elsewhere, so the ONLY thing that
#: can fail the health check is the network path to port 4000 -- the security group under test.
USER_DATA = """#!/bin/bash
cat > /opt/s2r-hc.py <<'EOF'
import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path == "/sync-health-check"
        self.send_response(200 if ok else 404)
        self.end_headers()
        if ok:
            self.wfile.write(b"OK")

    def log_message(self, *args):
        pass


http.server.HTTPServer(("0.0.0.0", 4000), Handler).serve_forever()
EOF
nohup /usr/bin/python3 /opt/s2r-hc.py >/dev/null 2>&1 &
"""


def _launch_template(ctx, name: str, sg: str, *, user_data: str | None = None) -> str:
    ec2 = ctx.client("ec2")
    data = {"ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
            "MetadataOptions": {"HttpTokens": "required"}}
    if user_data is not None:
        data["UserData"] = base64.b64encode(user_data.encode()).decode()
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}",
                                     gone_codes=("InvalidLaunchTemplateId.NotFound",)))
    return lt_id


#: The scenario's health check: an HTTP probe of a side port on a TCP traffic port.
HC = {"HealthCheckProtocol": "HTTP", "HealthCheckPort": "4000", "HealthCheckPath": "/sync-health-check",
      "HealthCheckIntervalSeconds": 20, "HealthCheckTimeoutSeconds": 10,
      "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 10}
TRAFFIC_PORT = 44300


def _target_group(ctx, vpc: str, name: str, **overrides) -> str:
    elbv2 = ctx.client("elbv2")
    hc = {**HC, **overrides}
    tg = elbv2.create_target_group(Name=name, Protocol="TCP", Port=TRAFFIC_PORT, VpcId=vpc,
                                   TargetType="instance", HealthCheckEnabled=True, **hc)
    arn = tg["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", retry_codes=("ResourceInUse",),
                                     gone_codes=("TargetGroupNotFound",)))
    return arn


def _internal_nlb(ctx, name: str, subnet: str, tg_arn: str) -> str:
    """An internal NLB in the helper subnet with one TCP listener forwarding to the target group.

    Not waited to `active` here: nothing that reads the attachment graph needs it, and a caller
    that needs health checks running polls target health instead."""
    elbv2 = ctx.client("elbv2")
    lb = elbv2.create_load_balancer(Name=name, Subnets=[subnet], Scheme="internal", Type="network",
                                    Tags=[{"Key": "Name", "Value": name}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _delete() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), f"nlb {arn}",
                  gone_codes=("LoadBalancerNotFound",))
        _poll(lambda: _lb_gone(ctx, arn), lambda g: g, timeout_s=300.0, interval_s=5.0,
              description=f"nlb {arn} gone")

    ctx.on_cleanup(_delete)
    elbv2.create_listener(LoadBalancerArn=arn, Protocol="TCP", Port=TRAFFIC_PORT,
                          DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])
    return arn


def _lb_gone(ctx, arn: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "LoadBalancerNotFound"
    return False


def _asg(ctx, name: str, lt_id: str, subnet: str, **kw) -> str:
    """An ASG on the launch template's $Latest version. Its delete is registered BEFORE the create
    and waits until the group is gone, so the instances' ENIs are released before the SG/subnet
    deletes that LIFO runs next."""
    asg = ctx.client("autoscaling")

    def _delete() -> None:
        _teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
                  f"asg {name}", retry_codes=("ScalingActivityInProgress", "ResourceInUse"),
                  gone_codes=("ValidationError",))
        _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
              lambda g: g == [], timeout_s=600.0, interval_s=10.0, description=f"asg {name} gone")

    ctx.on_cleanup(_delete)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, VPCZoneIdentifier=subnet,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"}, **kw)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
