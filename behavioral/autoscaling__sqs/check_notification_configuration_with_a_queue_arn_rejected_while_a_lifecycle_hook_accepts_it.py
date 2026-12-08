"""notification-configuration-with-a-queue-arn-rejected-while-a-lifecycle-hook-accepts-it."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-configuration-with-a-queue-arn-rejected-while-a-lifecycle-hook-accepts-it"
GROUP = "notification-target"
SERVICES = ["autoscaling", "sqs"]

_LABEL = "asg-notify-queue-arn"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _left(ctx, cap_s):
    """At most ``cap_s`` seconds, never past what the runner still allows."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 10.0))


def _undo(fn, *absent_codes):
    """Cleanup calling ``fn``; an error other than ``absent_codes`` propagates."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _refused(fn):
    """The ``(code, message)`` pair ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _subnet(ctx, ec2):
    """One tagged subnet in a fresh VPC, in a zone that offers the launch template's type."""
    offering = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offering)
    assert usable, f"no available zone offers {_SIZE!r}; offerings {sorted(offering)!r}"
    tag = [{"Key": "sim2real", "Value": _LABEL}]
    vpc_id = ec2.create_vpc(CidrBlock="10.72.4.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.4.0/27",
                                  AvailabilityZone=usable[0], TagSpecifications=[
                                      {"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    return subnet_id


def _drop_group(ctx, asg, name):
    """Force-delete the group, then poll until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    until = time.monotonic() + _left(ctx, 600.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > until:
            raise AssertionError(f"group {name} is still described after its delete")
        time.sleep(2)


def _zero_capacity_group(ctx, asg, ec2, subnet_id):
    """A group that never launches an instance, built on its own launch template."""
    ami = ctx.client("ssm").get_parameter(Name=_AMI)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": _SIZE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": _LABEL}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                         "InvalidLaunchTemplateId.NotFound"))
    name = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": _LABEL, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, name))
    return name


def _sender_role(ctx, iam, queue_arn):
    """A role Auto Scaling may assume, allowed to send to one queue only."""
    name = ctx.unique_name("sim2real-xsvc-asgsend-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-send"),
                         "NoSuchEntity"))
    return role_arn


def _hook_after_role_settles(asg, **request):
    """PutLifecycleHook, retried with backoff only while a new role cannot deliver the test yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            return asg.put_lifecycle_hook(**request)
        except ClientError as exc:
            error = exc.response["Error"]
            settling = (error["Code"] == "ValidationError"
                        and error["Message"].startswith("Unable to publish test message"))
            if attempt == 9 or not settling:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("PutLifecycleHook retries exhausted")


def _drain_until(ctx, sqs, url, done, cap_s):
    """Receive and delete every message until ``done(bodies)`` holds; raise when time runs out."""
    bodies = []
    until = time.monotonic() + _left(ctx, cap_s)
    while not done(bodies):
        if time.monotonic() > until:
            raise AssertionError(f"the queue never reached the expected content; got {bodies!r}")
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            bodies.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An Auto Scaling group's notification configuration takes only an SNS topic, so a queue ARN
    is refused and stored nowhere, while a lifecycle hook on that group delivers to the same queue.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutNotificationConfiguration.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    asg = ctx.client("autoscaling")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-asgq-"),
                           tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), _NO_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _sender_role(ctx, iam, queue_arn)
    group = _zero_capacity_group(ctx, asg, ec2, _subnet(ctx, ec2))

    got = _refused(lambda: asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=queue_arn,
        NotificationTypes=["autoscaling:EC2_INSTANCE_LAUNCH"]))
    # The refusal relays SNS's answer, whose request id and attempt count vary per call.
    masked = (got[0], re.sub(r"Attempt Count: \d+", "Attempt Count: <n>",
                             re.sub(r"Request ID: [0-9a-f-]+", "Request ID: <id>", got[1])))
    want = ("ValidationError", "Invalid parameter: TopicArn (Service: Sns, Status Code: 400, "
            "Request ID: <id>) (SDK Attempt Count: <n>)")
    assert masked == want, f"a queue ARN as TopicARN should be refused with {want!r}, got {masked!r}"
    configs = asg.describe_notification_configurations(
        AutoScalingGroupNames=[group])["NotificationConfigurations"]
    assert configs == [], f"the refused configuration must not be stored, found {len(configs)}"

    hook = "queue-hook"
    _hook_after_role_settles(
        asg, LifecycleHookName=hook, AutoScalingGroupName=group,
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        NotificationTargetARN=queue_arn, RoleARN=role_arn)
    bodies = _drain_until(
        ctx, sqs, url,
        lambda seen: any(b.get("Event") == "autoscaling:TEST_NOTIFICATION" for b in seen), 120.0)
    tests = [b for b in bodies if b.get("Event") == "autoscaling:TEST_NOTIFICATION"]
    assert len(tests) == 1, f"the queue should hold one test notification, got {len(tests)}"
    note = tests[0]
    assert (note.get("AutoScalingGroupName"), note.get("AccountId")) == (group, ctx.account), (
        f"the test notification should name the group and this account; keys {sorted(note)!r}")
    assert str(note.get("AutoScalingGroupARN", "")).endswith(f":autoScalingGroupName/{group}"), (
        "the test notification's AutoScalingGroupARN should end with the group's name")
    stray = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                WaitTimeSeconds=5).get("Messages", [])
    assert stray == [], f"the queue holds {len(stray)} message(s) beyond the hook's test"

    stored = [(h["LifecycleHookName"], h.get("NotificationTargetARN") == queue_arn)
              for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]]
    assert stored == [(hook, True)], f"the hook should be stored with the queue ARN, got {stored!r}"
    configs = asg.describe_notification_configurations(
        AutoScalingGroupNames=[group])["NotificationConfigurations"]
    assert configs == [], f"the group still has no notification configuration, found {len(configs)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
