"""asgdx-group-on-latest-keeps-symbolic-version-and-follows-new-sg."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-group-on-latest-keeps-symbolic-version-and-follows-new-sg"
GROUP = "resource-binding"
SERVICES = ['autoscaling', 'ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group created with a launch-template reference by ID alone still reports the template's
    name alongside the id, and keeps the symbolic `$Latest` selector after a second template
    version is created; resolving that selector now yields the new version's security group.
    """
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asgdx-sym-")
    net = _network(ctx, tok)
    sg1 = _bare_sg(ctx, net["vpc"], f"{tok}-a")
    sg2 = _bare_sg(ctx, net["vpc"], f"{tok}-b")
    lt = _launch_template(ctx, tok, sg1)
    name = _asg(ctx, tok, lt, net["subnet"], MinSize=0, MaxSize=2, DesiredCapacity=0)
    ec2.create_launch_template_version(LaunchTemplateId=lt, SourceVersion="1",
                                       LaunchTemplateData={"SecurityGroupIds": [sg2]})
    ref = _group(ctx, name)["LaunchTemplate"]
    assert ref == {"LaunchTemplateId": lt, "LaunchTemplateName": tok, "Version": "$Latest"}, (
        f"the group's template reference is {ref!r}")
    v = ec2.describe_launch_template_versions(LaunchTemplateId=lt, Versions=[ref["Version"]])["LaunchTemplateVersions"]
    got = [(x["VersionNumber"], x["LaunchTemplateData"].get("SecurityGroupIds")) for x in v]
    assert got == [(2, [sg2])], f"the group's {ref['Version']!r} resolves to {got!r}, expected [(2, [{sg2!r}])]"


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
    draining) within a bounded deadline; a not-found counts as done, and anything else raises."""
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
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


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
