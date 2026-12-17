"""launch-action-token-completed-under-the-terminating-hook-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-action-token-completed-under-the-terminating-hook-rejected"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "events"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCH = "autoscaling:EC2_INSTANCE_LAUNCHING"
_TERMINATE = "autoscaling:EC2_INSTANCE_TERMINATING"
_LAUNCH_ACTION = "EC2 Instance-launch Lifecycle Action"
_TAG = {"Key": "sim2real", "Value": CHECK}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a success raises naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _wait_for(ctx, probe, what: str, wanted: float = 420.0):
    """``probe()``'s first truthy answer; raises when none comes inside the budget."""
    left = ctx.time_left()
    end = time.monotonic() + (wanted if left is None else max(5.0, min(wanted, left - 120.0)))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet once terminated instances have released their interfaces."""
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
        time.sleep(min(2 ** attempt, 20))


def _delete_group(asg, name: str) -> None:
    """Force-delete the group when it still lists, then wait until it lists no more."""
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    end = time.monotonic() + 600
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > end:
            raise AssertionError(f"group {name!r} still listed 600 s after its delete")
        time.sleep(5)  # poll-interval: a group delete waits on instance termination


def _state(asg, instance: str) -> str:
    found = asg.describe_auto_scaling_instances(InstanceIds=[instance])["AutoScalingInstances"]
    assert len(found) == 1, f"describing the instance returned {len(found)} entries"
    return found[0]["LifecycleState"]


def _launch_events(ctx, sqs, events, group: str) -> str:
    """A queue the default bus fills with this group's launch lifecycle actions."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ltk-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-ltk-")
    pattern = {"source": ["aws.autoscaling"], "detail-type": [_LAUNCH_ACTION],
               "detail": {"AutoScalingGroupName": [group]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "launches", "Arn": arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["launches"]),
                             "ResourceNotFoundException"))
    return url


def _next_event(sqs, url: str):
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        return json.loads(msg["Body"])
    return None


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """The token in a launch lifecycle action event completes only under its own hook: naming
    the group's terminating hook is refused and the instance stays in Pending:Wait.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/completing-lifecycle-hooks.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    group = ctx.unique_name("sim2real-xsvc-ltk-")
    launch_hook = "on-launch"
    terminate_hook = "on-terminate"

    zone = _zone(ec2)
    vpc = ec2.create_vpc(CidrBlock="10.85.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.85.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-ltk-"),
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE, "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [_TAG]},
            {"ResourceType": "volume", "Tags": [_TAG]}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template),
                             "InvalidLaunchTemplateId.NotFound"))
    url = _launch_events(ctx, sqs, events, group)

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, HealthCheckGracePeriod=0,
        Tags=[{**_TAG, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _delete_group(asg, group))
    asg.put_lifecycle_hook(AutoScalingGroupName=group, LifecycleHookName=launch_hook,
                           LifecycleTransition=_LAUNCH, HeartbeatTimeout=600,
                           DefaultResult="ABANDON")
    asg.put_lifecycle_hook(AutoScalingGroupName=group, LifecycleHookName=terminate_hook,
                           LifecycleTransition=_TERMINATE, HeartbeatTimeout=300,
                           DefaultResult="CONTINUE")

    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=1)
    event = _wait_for(ctx, lambda: _next_event(sqs, url), "the launch lifecycle action event")
    detail = event["detail"]
    instance, token = detail["EC2InstanceId"], detail["LifecycleActionToken"]
    assert _INSTANCE_ID.fullmatch(instance), (
        f"launch action names an instance id of shape {len(instance)} chars, not i-<hex>")
    assert _UUID.fullmatch(token), (
        f"launch action token of {len(token)} chars is not a lowercase UUID")
    assert detail["LifecycleHookName"] == launch_hook, (
        f"launch action names hook {detail['LifecycleHookName']!r}")
    held = _wait_for(ctx, lambda: (lambda s: s if s == "Pending:Wait" else None)(
        _state(asg, instance)), "the launching instance held in Pending:Wait")
    assert held == "Pending:Wait", f"instance state {held!r}"

    refused = _refusal(lambda: asg.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=terminate_hook,
        LifecycleActionToken=token, LifecycleActionResult="CONTINUE"))
    assert refused == ("ValidationError", f"No Lifecycle Action found with token {token} for hook {terminate_hook}"), (
        f"completing the launch token under the terminating hook got {refused!r}")
    still = _state(asg, instance)
    assert still == "Pending:Wait", f"after the refused completion the instance is {still!r}"

    asg.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=launch_hook,
        LifecycleActionToken=token, LifecycleActionResult="CONTINUE")
    _wait_for(ctx, lambda: _state(asg, instance) == "InService",
              "the instance InService once its own hook completed")

    asg.delete_lifecycle_hook(AutoScalingGroupName=group, LifecycleHookName=terminate_hook)
    _delete_group(asg, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
