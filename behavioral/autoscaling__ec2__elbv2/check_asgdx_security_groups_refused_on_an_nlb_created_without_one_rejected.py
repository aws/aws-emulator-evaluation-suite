"""asgdx-security-groups-refused-on-an-nlb-created-without-one-rejected."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-security-groups-refused-on-an-nlb-created-without-one-rejected"
GROUP = "overly-permissive"
SERVICES = ["autoscaling", "ec2", "elbv2"]

#: SetSecurityGroups (elbv2 API reference): "You can't perform this operation on a Network Load
#: Balancer unless you specified a security group for the load balancer when you created it."
REFUSAL = ("InvalidConfigurationRequest",
           "You cannot set security groups on a Network Load Balancer which was created without any "
           "security groups.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetSecurityGroups naming the group's instance security group is refused on the SG-less
    internal NLB fronting the Auto Scaling group, and the NLB stays without security groups, while
    the identical call on a twin NLB created with a security group succeeds and replaces its set."""
    est = _fault_estate(ctx, "nosg")
    elbv2 = ctx.client("elbv2")
    assert _group(ctx, est["asg"])["TargetGroupARNs"] == [est["tg"]], "the group did not keep its target group"
    for arn in (est["nlb"], est["twin"]):
        _poll(lambda a=arn: _lb(ctx, a)["State"]["Code"], lambda s: s == "active", timeout_s=600.0,
              interval_s=10.0, description=f"nlb {arn} active")

    twin_before = _lb(ctx, est["twin"]).get("SecurityGroups", [])
    assert twin_before == [est["twin_sg"]], f"twin NLB was created with {twin_before!r}, expected {[est['twin_sg']]!r}"
    resp = elbv2.set_security_groups(LoadBalancerArn=est["twin"], SecurityGroups=[est["sg"]])
    assert resp["SecurityGroupIds"] == [est["sg"]], f"twin SetSecurityGroups answered {resp['SecurityGroupIds']!r}"
    twin_after = _lb(ctx, est["twin"]).get("SecurityGroups", [])
    assert twin_after == [est["sg"]], f"twin NLB reads {twin_after!r} after SetSecurityGroups, expected {[est['sg']]!r}"

    got = _error(lambda: elbv2.set_security_groups(LoadBalancerArn=est["nlb"], SecurityGroups=[est["sg"]]))
    assert got == REFUSAL, f"SetSecurityGroups on an NLB created without security groups answered {got!r}, expected {REFUSAL!r}"
    after = _lb(ctx, est["nlb"]).get("SecurityGroups", [])
    assert after == [], f"the refused call still left the SG-less NLB with security groups {after!r}"


def _fault_estate(ctx, tag: str) -> dict:
    """The scenario's fault graph: VPC/subnet, an ingress-less instance SG, a launch template that
    names it, a TCP target group behind an internal NLB created WITHOUT security groups, an
    ELB-type ASG at DesiredCapacity=0 attached to it, and a twin NLB created WITH a security group."""
    tok = ctx.unique_name(f"sim2real-asgdx-{tag}-")
    short = tok[-12:]
    net = _network(ctx, tok)
    sg = _bare_sg(ctx, net["vpc"], tok)
    twin_sg = _bare_sg(ctx, net["vpc"], f"{tok}-twin")
    lt = _launch_template(ctx, tok, sg)
    tg = _target_group(ctx, net["vpc"], f"s2r-{tag}-{short}")
    nlb = _internal_nlb(ctx, f"s2r-{tag}-{short}", net["subnet"], tg)
    twin = _internal_nlb(ctx, f"s2r-tw-{short}", net["subnet"], None, security_groups=[twin_sg])
    name = _asg(ctx, tok, lt, net["subnet"], MinSize=0, MaxSize=2, DesiredCapacity=0,
                HealthCheckType="ELB", HealthCheckGracePeriod=0, TargetGroupARNs=[tg])
    return {**net, "sg": sg, "twin_sg": twin_sg, "lt": lt, "tg": tg, "nlb": nlb, "twin": twin, "asg": name}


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS refuses it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise on anything else."""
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
            raise AssertionError(f"teardown of {what} failed: {code}: {exc}") from exc


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


#: The scenario's helper network: a /16 VPC whose single /23 subnet hosts the NLBs and the ASG.
VPC_CIDR = "172.25.0.0/16"
SUBNET_CIDR = "172.25.0.0/23"


def _network(ctx, tok: str) -> dict:
    """A fresh VPC + one /23 subnet in an AZ that offers t3.micro; no IGW, no NAT."""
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
    # The NLBs' ENIs outlive DeleteLoadBalancer by minutes, so the subnet delete retries on them.
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidSubnetID.NotFound",)))
    return {"vpc": vpc, "subnet": subnet, "az": azs[0]}


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule."""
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
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data,
                                    TagSpecifications=_tag_spec("launch-template", name))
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


def _target_group(ctx, vpc: str, name: str) -> str:
    elbv2 = ctx.client("elbv2")
    tg = elbv2.create_target_group(Name=name, Protocol="TCP", Port=TRAFFIC_PORT, VpcId=vpc,
                                   TargetType="instance", HealthCheckEnabled=True,
                                   Tags=[{"Key": "Name", "Value": name}], **HC)
    arn = tg["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", retry_codes=("ResourceInUse",),
                                     gone_codes=("TargetGroupNotFound",)))
    return arn


def _internal_nlb(ctx, name: str, subnet: str, tg_arn: str | None, *,
                  security_groups: list[str] | None = None) -> str:
    """An internal NLB in the helper subnet, with security groups only when named, and a TCP
    listener forwarding to the target group when one is given."""
    elbv2 = ctx.client("elbv2")
    extra = {"SecurityGroups": security_groups} if security_groups else {}
    lb = elbv2.create_load_balancer(Name=name, Subnets=[subnet], Scheme="internal", Type="network",
                                    Tags=[{"Key": "Name", "Value": name}], **extra)["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _delete() -> None:
        _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), f"nlb {arn}",
                  gone_codes=("LoadBalancerNotFound",))
        _poll(lambda: _lb_gone(ctx, arn), lambda g: g, timeout_s=300.0, interval_s=5.0,
              description=f"nlb {arn} gone")

    ctx.on_cleanup(_delete)
    if tg_arn is not None:
        elbv2.create_listener(LoadBalancerArn=arn, Protocol="TCP", Port=TRAFFIC_PORT,
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])
    return arn


def _lb(ctx, arn: str) -> dict:
    lbs = ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"]
    assert len(lbs) == 1, f"DescribeLoadBalancers({arn!r}) returned {len(lbs)} load balancers"
    return lbs[0]


def _lb_gone(ctx, arn: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "LoadBalancerNotFound"
    return False


def _asg(ctx, name: str, lt_id: str, subnet: str, **kw) -> str:
    """An ASG on the launch template's $Latest version. Its delete is registered BEFORE the create
    and waits until the group is gone, so the group is released before the deletes LIFO runs next."""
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
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        Tags=[{"Key": "Name", "Value": name, "PropagateAtLaunch": True}], **kw)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
