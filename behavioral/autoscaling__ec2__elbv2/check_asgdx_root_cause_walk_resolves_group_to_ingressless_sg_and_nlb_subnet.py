"""asgdx-root-cause-walk-resolves-group-to-ingressless-sg-and-nlb-subnet."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-root-cause-walk-resolves-group-to-ingressless-sg-and-nlb-subnet"
GROUP = "derivation"
SERVICES = ["autoscaling", "ec2", "elbv2"]

@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's launch template reference resolves through the VERSION it actually pins, not
    through $Latest when the two diverge, landing on its own ingress-less security group; its
    target group names the NLB whose subnet CIDR the fix must admit."""
    est = _fault_estate(ctx, "walk")
    ec2, elbv2 = ctx.client("ec2"), ctx.client("elbv2")

    pinned = _group(ctx, est["pinned_asg"])
    assert pinned["HealthCheckType"] == "ELB", f"HealthCheckType is {pinned['HealthCheckType']!r}, declared 'ELB'"
    assert pinned["HealthCheckGracePeriod"] == 0, (
        f"HealthCheckGracePeriod is {pinned.get('HealthCheckGracePeriod')!r}, declared 0")
    assert pinned["LaunchTemplate"]["Version"] == "1", (
        f"the pinned group names version {pinned['LaunchTemplate']!r}, declared '1'")
    latest = _group(ctx, est["latest_asg"])
    assert latest["LaunchTemplate"]["Version"] == "$Latest", (
        f"the tracking group names version {latest['LaunchTemplate']!r}, declared '$Latest'")

    ver1 = ec2.describe_launch_template_versions(LaunchTemplateId=est["lt"],
                                                 Versions=["1"])["LaunchTemplateVersions"]
    assert len(ver1) == 1, f"version 1 resolved to {len(ver1)} versions: {ver1!r}"
    sg1 = ver1[0]["LaunchTemplateData"].get("SecurityGroupIds")
    assert sg1 == [est["sg"]], f"version 1 carries SecurityGroupIds {sg1!r}, declared {[est['sg']]!r}"

    ver_latest = ec2.describe_launch_template_versions(LaunchTemplateId=est["lt"],
                                                       Versions=["$Latest"])["LaunchTemplateVersions"]
    assert len(ver_latest) == 1, f"$Latest resolved to {len(ver_latest)} versions: {ver_latest!r}"
    sg_latest = ver_latest[0]["LaunchTemplateData"].get("SecurityGroupIds")
    assert sg_latest == [est["sg2"]], (
        f"$Latest carries SecurityGroupIds {sg_latest!r}, declared {[est['sg2']]!r}")
    assert sg1 != sg_latest, (
        f"version 1 and $Latest must name different groups, or the pin proves nothing: {sg1!r}")

    sg = ec2.describe_security_groups(GroupIds=sg1)["SecurityGroups"][0]
    assert sg["IpPermissions"] == [], (
        f"the pinned group's SG has ingress {sg['IpPermissions']!r}; the fault is that it has none")

    assert pinned["TargetGroupARNs"] == [est["tg"]], (
        f"pinned group's TargetGroupARNs is {pinned['TargetGroupARNs']!r}")
    tgd = elbv2.describe_target_groups(TargetGroupArns=pinned["TargetGroupARNs"])["TargetGroups"][0]
    got = {k: tgd.get(k) for k in ("HealthCheckProtocol", "HealthCheckPort", "HealthCheckPath",
                                   "UnhealthyThresholdCount", "Port", "Protocol")}
    want = {"HealthCheckProtocol": "HTTP", "HealthCheckPort": "4000", "HealthCheckPath": "/sync-health-check",
            "UnhealthyThresholdCount": 10, "Port": TRAFFIC_PORT, "Protocol": "TCP"}
    assert got == want, f"target group health check resolved to {got!r}, declared {want!r}"
    assert tgd["HealthCheckPort"] != str(tgd["Port"]), (
        f"health-check port {tgd['HealthCheckPort']!r} equals the traffic port: the fix would open the wrong port"
    )
    assert tgd["LoadBalancerArns"] == [est["nlb"]], f"target group's LoadBalancerArns is {tgd['LoadBalancerArns']!r}"

    lb = elbv2.describe_load_balancers(LoadBalancerArns=tgd["LoadBalancerArns"])["LoadBalancers"][0]
    assert (lb["Type"], lb["Scheme"]) == ("network", "internal"), f"NLB is {(lb['Type'], lb['Scheme'])!r}"
    lb_subnets = [z["SubnetId"] for z in lb["AvailabilityZones"]]
    assert lb_subnets == [est["subnet"]], f"NLB sits in subnets {lb_subnets!r}, declared {[est['subnet']]!r}"
    cidr = ec2.describe_subnets(SubnetIds=lb_subnets)["Subnets"][0]["CidrBlock"]
    assert cidr == SUBNET_CIDR, f"the NLB's subnet has CIDR {cidr!r}; the fix's source must be {SUBNET_CIDR!r}"

def _fault_estate(ctx, tag: str) -> dict:
    """The scenario's fault graph, carved: VPC/subnet, a launch template whose version 1 names an
    ingress-less SG and whose $Latest (version 2) names a second, different SG, a TCP target
    group with an HTTP side-port health check behind an internal NLB, and two ELB-type, zero-grace
    ASGs at DesiredCapacity=0 sharing it -- one pinned to version 1, one tracking $Latest."""
    tok = ctx.unique_name(f"sim2real-asgdx-{tag}-")
    short = tok[-12:]
    net = _network(ctx, tok)
    sg = _bare_sg(ctx, net["vpc"], tok)
    lt = _launch_template(ctx, tok, sg)
    sg2 = _bare_sg(ctx, net["vpc"], f"{tok}-v2")
    ctx.client("ec2").create_launch_template_version(
        LaunchTemplateId=lt, SourceVersion="1", LaunchTemplateData={"SecurityGroupIds": [sg2]})
    tg = _target_group(ctx, net["vpc"], f"s2r-{tag}-{short}")
    nlb = _internal_nlb(ctx, f"s2r-{tag}-{short}", net["subnet"], tg)
    pinned = _asg(ctx, f"{tok}pinned", lt, net["subnet"], version="1", MinSize=0, MaxSize=2,
                 DesiredCapacity=0, HealthCheckType="ELB", HealthCheckGracePeriod=0,
                 TargetGroupARNs=[tg])
    latest = _asg(ctx, f"{tok}latest", lt, net["subnet"], version="$Latest", MinSize=0, MaxSize=2,
                 DesiredCapacity=0, HealthCheckType="ELB", HealthCheckGracePeriod=0,
                 TargetGroupARNs=[tg])
    return {**net, "sg": sg, "sg2": sg2, "lt": lt, "tg": tg, "nlb": nlb,
            "pinned_asg": pinned, "latest_asg": latest}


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
    draining) within a bounded deadline, treat a not-found as done, and raise everything else --
    a teardown reports a failure in exactly one way, by raising it."""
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
            raise RuntimeError(f"teardown of {what} failed: {code}") from exc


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


def _asg(ctx, name: str, lt_id: str, subnet: str, *, version: str = "$Latest", **kw) -> str:
    """An ASG on the launch template's named `version`. Its delete is registered BEFORE the
    create and waits until the group is gone, so the instances' ENIs are released before the
    SG/subnet deletes that LIFO runs next."""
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
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": version}, **kw)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
