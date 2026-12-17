"""group-keeps-an-elb-unhealthy-instance-until-elb-health-checks-are-on."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-keeps-an-elb-unhealthy-instance-until-elb-health-checks-are-on"
GROUP = "health-checks"
SERVICES = ["autoscaling", "ec2", "elbv2"]

_TYPE = "t3.micro"


def _poll(what, read, *, budget_s):
    """The first truthy ``read()``; raises naming ``what`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _within(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 180.0))


def _image(ec2):
    rows = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert rows, "no Amazon-owned AL2023 x86_64 image is listed in this region"
    return max(rows, key=lambda i: i["CreationDate"])["ImageId"]


def _ec2_state(ec2, instance_id):
    rows = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]]
    assert len(rows) == 1, f"describe_instances returned {len(rows)} entries for one id"
    return rows[0]["State"]["Name"]


def _group(asg, name):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(rows) == 1, f"describing the group returned {len(rows)} groups"
    return rows[0]


def _target_state(elb, tg_arn, instance_id):
    rows = elb.describe_target_health(TargetGroupArn=tg_arn,
                                      Targets=[{"Id": instance_id, "Port": 80}])["TargetHealthDescriptions"]
    return rows[0]["TargetHealth"]["State"] if rows else None


def _drop_group(asg, ec2, name, budget_s):
    """Force-delete the group and wait until it and its instances are gone."""
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not rows:
        return
    ids = [i["InstanceId"] for i in rows[0]["Instances"]]
    if rows[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _poll("the group deleted", lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], budget_s=budget_s)
    for iid in ids:
        _poll("a member terminated", lambda i=iid: _ec2_state(ec2, i) == "terminated", budget_s=budget_s)


def _drop_balancer(elb, arn, budget_s):
    """Delete the load balancer and wait until describing it answers not-found."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise

    def gone():
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _poll("the load balancer deleted", gone, budget_s=budget_s)


def _drop_target_group(elb, arn):
    """Delete the target group, backing off while a just-deleted listener still holds it."""
    for attempt in range(8):
        try:
            elb.delete_target_group(TargetGroupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 30))


def _drop_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group created without a health check type keeps an instance its target group reports
    unhealthy for as long as an ELB-type group on that target group takes to replace its own, and
    replaces it once its type is ELB.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/health-checks-overview.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    elb = ctx.client("elbv2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-asgelb-")
    short = ctx.unique_name("sim2real-hc-")
    tagged = [{"Key": "sim2real", "Value": name}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert len(zones) >= 2, f"the network has {len(zones)} zones offering {_TYPE}, expected two"
    lb_subnets = [net.subnets[z] for z in zones[:2]]

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": _image(ec2),
            "InstanceType": _TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": False,
                                   "Groups": [net.security_group_id], "DeleteOnTermination": True}],
            "TagSpecifications": [{"ResourceType": "volume", "Tags": tagged}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagged}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _drop_template(ec2, t))
    assert template_id.startswith("lt-"), f"launch template id has an unexpected form: {template_id!r}"

    tg_arn = elb.create_target_group(
        Name=short, Protocol="HTTP", Port=80, VpcId=net.vpc_id, TargetType="instance",
        HealthCheckProtocol="HTTP", HealthCheckPath="/", HealthCheckIntervalSeconds=5,
        HealthCheckTimeoutSeconds=2, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=tagged,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda a=tg_arn: _drop_target_group(elb, a))
    assert f":{ctx.account}:targetgroup/{short}/" in tg_arn, "the target group ARN does not name it"

    lb_arn = elb.create_load_balancer(
        Name=short, Type="application", Scheme="internal", Subnets=lb_subnets,
        SecurityGroups=[net.security_group_id], Tags=tagged,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb_arn: _drop_balancer(elb, a, _within(ctx, 300.0)))
    assert f":{ctx.account}:loadbalancer/app/{short}/" in lb_arn, "the load balancer ARN does not name it"
    elb.create_listener(LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
                        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])

    control = f"{name}-elb"
    for group, extra in ((name, {}), (control, {"HealthCheckType": "ELB"})):
        asg.create_auto_scaling_group(
            AutoScalingGroupName=group,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
            MinSize=1, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=net.subnets[zones[0]],
            TargetGroupARNs=[tg_arn], HealthCheckGracePeriod=0,
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
                   "ResourceId": group, "ResourceType": "auto-scaling-group"}],
            **extra,
        )
        ctx.on_cleanup(lambda g=group: _drop_group(asg, ec2, g, _within(ctx, 900.0)))
    assert _group(asg, name)["HealthCheckType"] == "EC2", (
        f"a group created with no type reports {_group(asg, name)['HealthCheckType']!r}")
    assert _group(asg, control)["HealthCheckType"] == "ELB", (
        f"a group created with type ELB reports {_group(asg, control)['HealthCheckType']!r}")

    _poll("the load balancer active", lambda: elb.describe_load_balancers(
        LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"] == "active",
        budget_s=_within(ctx, 600.0))

    def in_service(group):
        return _poll(f"one in-service instance in {group}", lambda: [
            i["InstanceId"] for i in _group(asg, group)["Instances"] if i["LifecycleState"] == "InService"],
            budget_s=_within(ctx, 600.0))

    members, controls = in_service(name), in_service(control)
    assert len(members) == 1 and len(controls) == 1, f"in service: {members!r} and {controls!r}, expected one each"
    instance_id, control_id = members[0], controls[0]
    assert instance_id.startswith("i-"), f"instance id has an unexpected form: {instance_id!r}"

    # Nothing listens on port 80, so the target group's checks fail on both instances.
    _poll("the target group reporting the instance unhealthy",
          lambda: _target_state(elb, tg_arn, instance_id) == "unhealthy", budget_s=_within(ctx, 600.0))

    def held_until_control_replaced():
        """Asserts the EC2-type group keeps its instance on every read; true once the ELB-type group
        has terminated its instance and has a different one in service."""
        held = [(i["InstanceId"], i["LifecycleState"], i["HealthStatus"])
                for i in _group(asg, name)["Instances"]]
        assert held == [(instance_id, "InService", "Healthy")], (
            f"with EC2 health checks the group changed its unhealthy target: {held!r}")
        target = _target_state(elb, tg_arn, instance_id)
        assert target == "unhealthy", f"the target group now reports the instance {target!r}"
        now = [i["InstanceId"] for i in _group(asg, control)["Instances"] if i["LifecycleState"] == "InService"]
        return _ec2_state(ec2, control_id) == "terminated" and now and control_id not in now

    # The hold lasts until the ELB-type group on the same target group has replaced its instance.
    _poll("the ELB-type group replacing its target-unhealthy instance", held_until_control_replaced,
          budget_s=_within(ctx, 900.0))
    asg.update_auto_scaling_group(AutoScalingGroupName=control, MinSize=0, DesiredCapacity=0)

    asg.update_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="ELB",
                                  HealthCheckGracePeriod=0)
    updated = _group(asg, name)
    assert updated["HealthCheckType"] == "ELB", f"the group's type reads {updated['HealthCheckType']!r}"
    _poll("the group terminating the target-unhealthy instance",
          lambda: _ec2_state(ec2, instance_id) == "terminated", budget_s=_within(ctx, 900.0))
    # Stop the replacement cycle: a new instance would fail the same target checks.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="EC2",
                                  MinSize=0, DesiredCapacity=0)
    _poll("the group no longer listing the terminated instance", lambda: instance_id not in [
        i["InstanceId"] for i in _group(asg, name)["Instances"]], budget_s=_within(ctx, 300.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
