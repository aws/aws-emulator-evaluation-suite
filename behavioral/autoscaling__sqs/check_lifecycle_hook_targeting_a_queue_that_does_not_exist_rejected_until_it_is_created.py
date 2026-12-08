"""lifecycle-hook-targeting-a-queue-that-does-not-exist-rejected-until-it-is-created."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-targeting-a-queue-that-does-not-exist-rejected-until-it-is-created"
GROUP = "notification-target"
SERVICES = ["autoscaling", "sqs"]

_LABEL = "asg-hook-missing-queue"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_TAIL = ". Please check your target and role configuration and try to put lifecycle hook again."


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
    vpc_id = ec2.create_vpc(CidrBlock="10.72.6.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.6.0/27",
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



def _role_for(ctx, iam, queue_arns):
    """A role Auto Scaling assumes, whose own policy allows sending to the given queues."""
    name = ctx.unique_name("sim2real-xsvc-asgsend-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-send"),
                         "NoSuchEntity"))
    return role_arn


def _is_test(body, group):
    """Whether ``body`` is the Auto Scaling test notification for ``group``."""
    return (body.get("Event") == "autoscaling:TEST_NOTIFICATION"
            and body.get("AutoScalingGroupName") == group)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutLifecycleHook sends a test message before it stores a hook, so a queue ARN with no queue
    behind it is refused and stores nothing; once that queue exists the identical call succeeds.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutLifecycleHook.html
    """
    asg = ctx.client("autoscaling")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    live_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-asgq-live-"),
                                tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=live_url), _NO_QUEUE))
    live_arn = sqs.get_queue_attributes(
        QueueUrl=live_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    later_name = ctx.unique_name("sim2real-xsvc-asgq-later-")
    later_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{later_name}"
    role_arn = _role_for(ctx, iam, [live_arn, later_arn])
    group = _zero_capacity_group(ctx, asg, ec2, _subnet(ctx, ec2))
    hook = {"AutoScalingGroupName": group, "RoleARN": role_arn,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING"}

    # Legal neighbour: the same role and group with a queue that exists.
    _hook_after_role_settles(asg, LifecycleHookName="live-hook", NotificationTargetARN=live_arn,
                             **hook)
    seen = _drain_until(ctx, sqs, live_url, lambda b: any(_is_test(x, group) for x in b), 120.0)
    assert len(seen) == 1 and _is_test(seen[0], group), (
        f"the existing queue should hold exactly one test notification, got {seen!r}")

    got = _refused(lambda: asg.put_lifecycle_hook(
        LifecycleHookName="later-hook", NotificationTargetARN=later_arn, **hook))
    masked = (got[0], got[1].replace(later_arn, "<queue-arn>").replace(role_arn, "<role-arn>"))
    want = ("ValidationError", "Unable to publish test message to notification target "
            "<queue-arn> using IAM role <role-arn>" + _TAIL)
    assert masked == want, f"a queue that does not exist should be refused with {want!r}, got {masked!r}"
    names = sorted(h["LifecycleHookName"] for h in
                   asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"])
    assert names == ["live-hook"], f"the refused hook must not be stored; hooks are {names!r}"

    later_url = sqs.create_queue(QueueName=later_name, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=later_url), _NO_QUEUE))
    # A queue just created may take a moment to accept sends, so the identical call is retried.
    _hook_after_role_settles(asg, LifecycleHookName="later-hook",
                             NotificationTargetARN=later_arn, **hook)
    late = _drain_until(ctx, sqs, later_url, lambda b: any(_is_test(x, group) for x in b), 120.0)
    assert len(late) == 1 and _is_test(late[0], group), (
        f"the new queue should receive exactly one test notification, got {late!r}")
    stored = sorted((h["LifecycleHookName"], h.get("NotificationTargetARN") == later_arn) for h in
                    asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"])
    assert stored == [("later-hook", True), ("live-hook", False)], (
        f"both hooks should be stored, the second on the new queue: {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
