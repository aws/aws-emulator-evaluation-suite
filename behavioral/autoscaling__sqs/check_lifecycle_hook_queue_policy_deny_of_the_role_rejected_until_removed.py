"""lifecycle-hook-queue-policy-deny-of-the-role-rejected-until-removed."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-queue-policy-deny-of-the-role-rejected-until-removed"
GROUP = "notification-target"
SERVICES = ["autoscaling", "sqs"]

_LABEL = {"Key": "sim2real", "Value": "hook-denied-queue"}
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PUBLISH_FAILED = "Unable to publish test message to notification target"
_PUBLISH_ADVICE = (". Please check your target and role configuration and try to put "
                   "lifecycle hook again.")
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _remaining(ctx, ceiling_s):
    """The smaller of ``ceiling_s`` and the runner's remaining time, less a short margin."""
    left = ctx.time_left()
    return ceiling_s if left is None else max(1.0, min(ceiling_s, left - 10.0))


def _undo(action, *missing):
    """Cleanup calling ``action``; it returns quietly only on the resource's not-found codes."""

    def call():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(call):
    """The ``(code, message)`` a refused call raised; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _make_queue(ctx, sqs, name, attributes):
    """A standard queue under ``name`` with ``attributes``, deleted at cleanup."""
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), _GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, queue_arn


def _zero_capacity_group(ctx, ec2, asg):
    """An Auto Scaling group that launches nothing, in a subnet of a VPC made for it."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available zone"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.88.10.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_LABEL]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.88.10.0/27", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_LABEL]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-hookd-lt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_LABEL]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                         "InvalidLaunchTemplateId.NotFound"))
    name = ctx.unique_name("sim2real-xsvc-hookd-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id, Tags=[{**_LABEL, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, name))
    return name


def _remove_group(ctx, asg, name):
    """Force-delete the group, then poll until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    give_up = time.monotonic() + _remaining(ctx, 300.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > give_up:
            raise AssertionError(f"group {name} is still described after its delete")
        time.sleep(2)


def _sender_role(ctx, iam, queue_arns):
    """A role Auto Scaling may assume, allowed by its own policy to send to each queue ARN."""
    role_name = ctx.unique_name("sim2real-xsvc-hookd-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "autoscaling.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": queue_arns}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="queue-send",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name,
                                                        PolicyName="queue-send"),
                         "NoSuchEntity"))
    return role_arn


def _put_hook_when_deliverable(asg, **hook):
    """PutLifecycleHook, repeated with backoff while its test message cannot be published yet
    (a new role or queue takes a moment to become usable)."""
    pause = 2.0
    for attempt in range(10):
        try:
            return asg.put_lifecycle_hook(**hook)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationError" or (
                    _PUBLISH_FAILED not in err["Message"]):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("PutLifecycleHook retries exhausted")


def _await_test_message(ctx, sqs, url, group):
    """Drain ``url`` until the test notification naming ``group`` shows up."""
    bodies = []
    give_up = time.monotonic() + _remaining(ctx, 120.0)
    while time.monotonic() < give_up:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            bodies.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        for body in bodies:
            if (body.get("Event"), body.get("AutoScalingGroupName")) == (
                    "autoscaling:TEST_NOTIFICATION", group):
                return body
    raise AssertionError(f"no test notification for the group reached the queue; "
                         f"{len(bodies)} other message(s) seen")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "plane:control")
def run(ctx) -> None:
    """A queue policy denying the hook's role overrides the role's own allow: PutLifecycleHook is
    refused and stores nothing, and once the policy is removed the same call is accepted.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    sqs = ctx.client("sqs")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    open_url, open_arn = _make_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-hookd-open-"), {})
    shut_name = ctx.unique_name("sim2real-xsvc-hookd-shut-")
    shut_arn = open_arn.rsplit(":", 1)[0] + ":" + shut_name
    role_arn = _sender_role(ctx, iam, [open_arn, shut_arn])
    account_root = role_arn.split(":role/", 1)[0] + ":root"
    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "refuse-hook-role", "Effect": "Deny", "Principal": {"AWS": account_root},
        "Action": "sqs:SendMessage", "Resource": shut_arn,
        "Condition": {"ArnEquals": {"aws:PrincipalArn": role_arn}}}]}
    # The deny is part of the queue from its creation, well before the hook is put.
    shut_url, made_arn = _make_queue(ctx, sqs, shut_name, {"Policy": json.dumps(deny)})
    assert made_arn == shut_arn, (
        f"the queue ARN should end in its name {shut_name!r}; it ends in "
        f"{made_arn.rsplit(':', 1)[-1]!r} and its prefix "
        f"{'matches' if made_arn.rsplit(':', 1)[0] == shut_arn.rsplit(':', 1)[0] else 'differs'}")
    group = _zero_capacity_group(ctx, ec2, asg)

    # Positive control: the same role delivers to a queue with no resource policy.
    _put_hook_when_deliverable(
        asg, AutoScalingGroupName=group, LifecycleHookName="to-open-queue",
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        NotificationTargetARN=open_arn, RoleARN=role_arn)
    _await_test_message(ctx, sqs, open_url, group)

    shut_hook = {
        "AutoScalingGroupName": group, "LifecycleHookName": "to-denying-queue",
        "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
        "NotificationTargetARN": shut_arn, "RoleARN": role_arn}
    got = _refused(lambda: asg.put_lifecycle_hook(**shut_hook))
    code, message = got
    assert code == "ValidationError", (
        f"a queue whose policy denies the role should be refused with ValidationError; "
        f"got {code!r}")
    assert message.startswith(f"{_PUBLISH_FAILED} ") and message.endswith(_PUBLISH_ADVICE), (
        f"a queue whose policy denies the role should be refused as a test message that could not "
        f"be published; "
        f"got a {len(message)}-character message of another form")
    assert shut_arn in message and f"using IAM role {role_arn}." in message, (
        f"the refusal should name the target queue and the role: queue "
        f"{'named' if shut_arn in message else 'missing'}, role "
        f"{'named' if role_arn in message else 'missing'}")

    stored = [h["LifecycleHookName"] for h in asg.describe_lifecycle_hooks(
        AutoScalingGroupName=group)["LifecycleHooks"]]
    assert stored == ["to-open-queue"], f"the refused hook must not be stored: {stored!r}"
    counters = sqs.get_queue_attributes(
        QueueUrl=shut_url, AttributeNames=["ApproximateNumberOfMessages",
                                           "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    assert counters == {"ApproximateNumberOfMessages": "0",
                        "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the denying queue must hold nothing after the refusal: {counters!r}")

    # Restore: remove the queue policy; the identical call is accepted and delivers.
    sqs.set_queue_attributes(QueueUrl=shut_url, Attributes={"Policy": ""})
    left = sqs.get_queue_attributes(QueueUrl=shut_url, AttributeNames=["Policy"]).get(
        "Attributes", {})
    assert "Policy" not in left, f"the queue policy should be gone: {sorted(left)!r}"
    _put_hook_when_deliverable(asg, **shut_hook)
    note = _await_test_message(ctx, sqs, shut_url, group)
    assert note.get("AccountId") == ctx.account, (
        "the test message should carry the group's account")
    hooks = {h["LifecycleHookName"]: h["NotificationTargetARN"]
             for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]}
    assert hooks == {"to-open-queue": open_arn, "to-denying-queue": shut_arn}, (
        f"both hooks should be stored with their own targets: {sorted(hooks)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
