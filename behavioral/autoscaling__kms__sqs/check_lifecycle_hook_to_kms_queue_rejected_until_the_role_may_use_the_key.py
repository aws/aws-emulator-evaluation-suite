"""lifecycle-hook-to-kms-queue-rejected-until-the-role-may-use-the-key."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-to-kms-queue-rejected-until-the-role-may-use-the-key"
GROUP = "notification-target"
SERVICES = ["autoscaling", "kms", "sqs"]

_LABEL = {"Key": "sim2real", "Value": "hook-kms-queue"}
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


def _own_key(ctx, kms):
    """A symmetric key for the encrypted queue, scheduled for deletion as the last cleanup."""
    key_id = kms.create_key(Description="sim2real-xsvc-hook-kms-queue",
                            Tags=[{"TagKey": "sim2real", "TagValue": _LABEL["Value"]}],
                            )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_undo(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
                         "NotFoundException"))
    return key_id


def _drop_queue(ctx, sqs, url):
    """Delete the queue, then poll until SQS no longer resolves its URL."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE_QUEUE:
            raise
    name = url.rsplit("/", 1)[1]
    give_up = time.monotonic() + _remaining(ctx, 120.0)
    while True:
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE_QUEUE:
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"queue {name} still resolves after its delete")
        time.sleep(2)


def _queue(ctx, sqs, prefix, attributes):
    """A standard queue with ``attributes``; its cleanup waits until it is gone."""
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), Attributes=attributes,
                           tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(lambda: _drop_queue(ctx, sqs, url))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, queue_arn


def _zero_capacity_group(ctx, ec2, asg):
    """An Auto Scaling group that launches nothing, in a subnet of a VPC made for it."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available zone"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.88.8.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_LABEL]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.88.8.0/27", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_LABEL]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-hookk-lt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_LABEL]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                         "InvalidLaunchTemplateId.NotFound"))
    name = ctx.unique_name("sim2real-xsvc-hookk-asg-")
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


def _hook_role(ctx, iam, queue_arns):
    """A role Auto Scaling may assume that can send to the queues but holds no key permission."""
    role_name = ctx.unique_name("sim2real-xsvc-hookk-role-")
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
    return role_name, role_arn


def _put_hook_when_deliverable(asg, **hook):
    """PutLifecycleHook, repeated with backoff while its test message cannot be published yet
    (a role or a grant just written takes a moment to become effective)."""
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


def _depth(sqs, url):
    """The queue's visible and in-flight counters."""
    return sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages",
                                      "ApproximateNumberOfMessagesNotVisible"])["Attributes"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutLifecycleHook refuses a queue encrypted with a customer key while its role may send but
    not use the key; once the role is granted the key, the same call is accepted and delivers.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html
    """
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    key_id = _own_key(ctx, kms)
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]
    plain_url, plain_arn = _queue(ctx, sqs, "sim2real-xsvc-hookk-plain-", {})
    sealed_url, sealed_arn = _queue(ctx, sqs, "sim2real-xsvc-hookk-sealed-",
                                    {"KmsMasterKeyId": key_arn})
    role_name, role_arn = _hook_role(ctx, iam, [plain_arn, sealed_arn])
    group = _zero_capacity_group(ctx, ec2, asg)

    # Positive control: the role is effective and delivers to the unencrypted queue.
    _put_hook_when_deliverable(
        asg, AutoScalingGroupName=group, LifecycleHookName="to-plain-queue",
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        NotificationTargetARN=plain_arn, RoleARN=role_arn)
    _await_test_message(ctx, sqs, plain_url, group)

    sealed_hook = {
        "AutoScalingGroupName": group, "LifecycleHookName": "to-sealed-queue",
        "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
        "NotificationTargetARN": sealed_arn, "RoleARN": role_arn}
    got = _refused(lambda: asg.put_lifecycle_hook(**sealed_hook))
    code, message = got
    assert code == "ValidationError", (
        f"a role without the queue key's permissions should be refused with ValidationError; "
        f"got {code!r}")
    assert message.startswith(f"{_PUBLISH_FAILED} ") and message.endswith(_PUBLISH_ADVICE), (
        f"a role without the queue key's permissions should be refused as a test message "
        f"that could not be published; "
        f"got a {len(message)}-character message of another form")
    assert sealed_arn in message and f"using IAM role {role_arn}." in message, (
        f"the refusal should name the target queue and the role: queue "
        f"{'named' if sealed_arn in message else 'missing'}, role "
        f"{'named' if role_arn in message else 'missing'}")

    stored = [h["LifecycleHookName"] for h in asg.describe_lifecycle_hooks(
        AutoScalingGroupName=group)["LifecycleHooks"]]
    assert stored == ["to-plain-queue"], f"the refused hook must not be stored: {stored!r}"
    assert _depth(sqs, sealed_url) == {"ApproximateNumberOfMessages": "0",
                                       "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the encrypted queue must hold nothing after the refusal: {_depth(sqs, sealed_url)!r}")

    # Restore: grant the role the key, and the identical call is accepted and delivers.
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
        "Resource": key_arn}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="queue-key",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name,
                                                        PolicyName="queue-key"),
                         "NoSuchEntity"))
    _put_hook_when_deliverable(asg, **sealed_hook)
    note = _await_test_message(ctx, sqs, sealed_url, group)
    assert note.get("AccountId") == ctx.account, (
        "the test message read back from the encrypted queue should carry the group's account")

    attrs = sqs.get_queue_attributes(QueueUrl=sealed_url,
                                     AttributeNames=["KmsMasterKeyId"])["Attributes"]
    assert attrs.get("KmsMasterKeyId") == key_arn, (
        "the delivering queue should still be encrypted with the check's own key")
    hooks = {h["LifecycleHookName"]: h["NotificationTargetARN"]
             for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]}
    assert hooks == {"to-plain-queue": plain_arn, "to-sealed-queue": sealed_arn}, (
        f"both hooks should be stored with their own targets: {sorted(hooks)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
