"""launch-template-redelete-rejected-while-its-instance-stays-in-service."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-redelete-rejected-while-its-instance-stays-in-service"
GROUP = "launch-template-lifecycle"
SERVICES = ["ec2", "elb"]

_TYPE = "t3.micro"
_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.4.0/24"


def _tag_spec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _until(read, ok, budget_s: float, what: str):
    """Poll ``read`` until ``ok`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "DescribeImages returned no Amazon Linux 2023 x86_64 image owned by amazon"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_clb(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer, then wait for its network interfaces to leave the VPC."""
    elb.delete_load_balancer(LoadBalancerName=name)
    deadline = time.monotonic() + 300
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc_id]},
                {"Name": "description", "Values": [f"ELB {name}"]},
            ]
        )["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} load balancer interface(s) still in the VPC after 300s")
        time.sleep(2)


def _health(elb, name: str, instance_id: str) -> str:
    states = elb.describe_instance_health(LoadBalancerName=name, Instances=[{"InstanceId": instance_id}])[
        "InstanceStates"
    ]
    return states[0]["State"] if states else "<none>"


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a launch template leaves the instance launched from it InService behind a load
    balancer, and the template is gone: a second delete by name is refused as not found.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/delete-launch-template.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    name = ctx.unique_name("sim2real-xsvc-ltclb")

    image_id = _latest_al2023(ec2)
    zone = _zone_for(ec2)

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[_tag_spec("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[_tag_spec("subnet", name)],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    lb_sg = ec2.create_security_group(
        GroupName=f"{name}-lb", Description="sim2real load balancer group", VpcId=vpc_id,
        TagSpecifications=[_tag_spec("security-group", f"{name}-lb")],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=lb_sg), "InvalidGroup.NotFound"))
    node_sg = ec2.create_security_group(
        GroupName=f"{name}-node", Description="sim2real instance group", VpcId=vpc_id,
        TagSpecifications=[_tag_spec("security-group", f"{name}-node")],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=node_sg), "InvalidGroup.NotFound"))
    # The health check reaches sshd only from the load balancer's own group.
    ec2.authorize_security_group_ingress(
        GroupId=node_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": lb_sg}]}],
    )

    template = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": _TYPE, "SecurityGroupIds": [node_sg]},
        TagSpecifications=[_tag_spec("launch-template", name)],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"the launch template id has length {len(template_id)} and is not lt- plus 17 hex digits"
    )

    instance_id = ec2.run_instances(
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        SubnetId=subnet_id, MinCount=1, MaxCount=1,
        TagSpecifications=[_tag_spec("instance", name), _tag_spec("volume", name)],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), (
        f"the launched instance id has length {len(instance_id)} and is not i- plus 17 hex digits"
    )

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP", "InstancePort": 22}],
        Subnets=[subnet_id], SecurityGroups=[lb_sg], Scheme="internal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_clb(elb, ec2, name, vpc_id), "LoadBalancerNotFound"))
    elb.configure_health_check(
        LoadBalancerName=name,
        HealthCheck={"Target": "TCP:22", "Interval": 6, "Timeout": 3, "UnhealthyThreshold": 2, "HealthyThreshold": 2},
    )

    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": instance_id}])
    _until(lambda: _health(elb, name, instance_id), lambda s: s == "InService", _cap(ctx, 600),
           "the instance launched from the template InService")

    deleted = ec2.delete_launch_template(LaunchTemplateId=template_id)["LaunchTemplate"]
    assert (deleted["LaunchTemplateId"], deleted["LaunchTemplateName"]) == (template_id, name), (
        f"DeleteLaunchTemplate echoed id/name {deleted.get('LaunchTemplateId')!r}/"
        f"{deleted.get('LaunchTemplateName')!r}, not the template it was given"
    )

    gone = _refusal(lambda: ec2.delete_launch_template(LaunchTemplateName=name))
    assert gone == (
        "InvalidLaunchTemplateName.NotFoundException",
        f"The specified launch template, with template name {name}, does not exist.",
    ), f"a second delete of the deleted template by name answered {gone!r}"

    # Effect absent on the instance: three consecutive health reads all report InService.
    seen = []
    for _ in range(3):
        seen.append(_health(elb, name, instance_id))
        time.sleep(2)
    assert seen == ["InService"] * 3, f"after the template was deleted the load balancer read {seen!r}"

    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    instance = reservations[0]["Instances"][0]
    assert instance["State"]["Name"] == "running", (
        f"the instance left running after its template was deleted: {instance['State']['Name']!r}"
    )
    lt_tags = {t["Key"]: t["Value"] for t in instance.get("Tags", []) if t["Key"].startswith("aws:ec2launchtemplate:")}
    assert lt_tags.get("aws:ec2launchtemplate:id") == template_id, (
        f"the instance's launch-template tags no longer name the template it came from: {sorted(lt_tags)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
