"""lifecycle-hook-fifo-queue-target-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-fifo-queue-target-rejected"
GROUP = "notification-target"
SERVICES = ["autoscaling", "sqs"]

_TAG = {"Key": "sim2real", "Value": "lifecycle-hook-fifo"}
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_UNABLE = "Unable to publish test message to notification target"


def _budget_s(ctx, cap_s):
    """cap_s, bounded by what the runner has left less a margin for the wait's own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _gone(undo, *codes):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _network(ctx, ec2):
    """A private VPC and one subnet in a zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}: {sorted(offered)!r}"
    spec = [{"ResourceType": "vpc", "Tags": [_TAG]}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/24", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.61.0.0/26", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _empty_group(ctx, asg, ec2, subnet):
    """An Auto Scaling group of capacity zero; its cleanup waits until the group is gone."""
    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    lt = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                         "InvalidLaunchTemplateId.NotFound"))
    group = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))
    return group


def _delete_group(ctx, asg, group):
    """Force-delete the group and wait until DescribeAutoScalingGroups no longer lists it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {group} still listed after its delete")
        time.sleep(2)


def _notifier_role(ctx, iam, queue_arns):
    """A role Auto Scaling assumes to send to the given queues."""
    name = ctx.unique_name("sim2real-xsvc-hookrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                         "NoSuchEntity"))
    return arn


def _put_hook_once_role_works(ctx, asg, **kwargs):
    """PutLifecycleHook, retried only while the new role cannot yet publish its test message."""
    delay = 2.0
    for attempt in range(10):
        try:
            return asg.put_lifecycle_hook(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationError" or _UNABLE not in err["Message"]:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _test_notifications(ctx, sqs, url, group, want, budget):
    """Receive until ``want`` test notifications for ``group`` arrived; return every body seen."""
    seen = []
    deadline = time.monotonic() + _budget_s(ctx, budget)
    while True:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            seen.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        hits = [b for b in seen if b.get("Event") == "autoscaling:TEST_NOTIFICATION"
                and b.get("AutoScalingGroupName") == group]
        if len(hits) >= want or time.monotonic() > deadline:
            return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control")
def run(ctx) -> None:
    """PutLifecycleHook refuses a FIFO queue as its notification target: no hook is stored and
    the FIFO queue gets nothing, while a standard queue the same role can reach is accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    asg = ctx.client("autoscaling")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    std_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-hook-std-"),
                               tags={"sim2real": _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=std_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    fifo_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-hook-fifo-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=fifo_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = {u: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["QueueArn"])
           ["Attributes"]["QueueArn"] for u in (std_url, fifo_url)}

    role = _notifier_role(ctx, iam, [arn[std_url], arn[fifo_url]])
    group = _empty_group(ctx, asg, ec2, _network(ctx, ec2))

    # Positive control: the same role and group accept a standard queue and deliver its test.
    _put_hook_once_role_works(
        ctx, asg, LifecycleHookName="to-standard", AutoScalingGroupName=group,
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        NotificationTargetARN=arn[std_url], RoleARN=role)
    bodies = _test_notifications(ctx, sqs, std_url, group, 1, 120.0)
    tests = [b for b in bodies if b.get("Event") == "autoscaling:TEST_NOTIFICATION"]
    assert len(tests) == 1, f"the standard queue should hold one test notification: {bodies!r}"

    got = _refusal(lambda: asg.put_lifecycle_hook(
        LifecycleHookName="to-fifo", AutoScalingGroupName=group,
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        NotificationTargetARN=arn[fifo_url], RoleARN=role))
    assert arn[fifo_url] in got[1] and role in got[1], (
        f"the refusal should name the FIFO queue and the role: {got!r}")
    masked = (got[0], got[1].replace(arn[fifo_url], "<queue-arn>").replace(role, "<role-arn>"))
    want = ("ValidationError",
            f"{_UNABLE} <queue-arn> using IAM role <role-arn>. Please check your target and "
            "role configuration and try to put lifecycle hook again.")
    assert masked == want, f"a FIFO queue target should be refused with {want!r}, got {masked!r}"

    # Settle control: a hook put after the refusal delivers its test to the standard queue, so
    # any test notification the refused FIFO target had been sent would have arrived by now.
    asg.put_lifecycle_hook(
        LifecycleHookName="to-standard-later", AutoScalingGroupName=group,
        LifecycleTransition="autoscaling:EC2_INSTANCE_TERMINATING",
        NotificationTargetARN=arn[std_url], RoleARN=role)
    later = _test_notifications(ctx, sqs, std_url, group, 1, 120.0)
    later_tests = [b for b in later if b.get("Event") == "autoscaling:TEST_NOTIFICATION"]
    assert len(later_tests) == 1, (
        f"the hook put after the refusal should deliver one test notification: {later!r}")

    hooks = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    names = sorted(h["LifecycleHookName"] for h in hooks)
    assert names == ["to-standard", "to-standard-later"], (
        f"only the two standard-queue hooks may exist, found {names!r}")
    depth = sqs.get_queue_attributes(
        QueueUrl=fifo_url, AttributeNames=["ApproximateNumberOfMessages",
                                           "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0",
                     "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the refused FIFO target must hold no message, its counters read {depth!r}")
    stray = sqs.receive_message(QueueUrl=fifo_url, WaitTimeSeconds=1).get("Messages", [])
    assert stray == [], f"the FIFO queue received {len(stray)} message(s) from a refused hook"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
