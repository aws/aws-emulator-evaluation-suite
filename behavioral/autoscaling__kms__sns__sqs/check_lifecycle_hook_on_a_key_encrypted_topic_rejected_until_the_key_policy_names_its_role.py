"""lifecycle-hook-on-a-key-encrypted-topic-rejected-until-the-key-policy-names-its-role."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-on-a-key-encrypted-topic-rejected-until-the-key-policy-names-its-role"
GROUP = "notification-target"
SERVICES = ["autoscaling", "kms", "sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "ekhook"}
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NOT_PUBLISHED = "Unable to publish test message to notification target"
_TEST_EVENT = "autoscaling:TEST_NOTIFICATION"
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _deadline(ctx, cap_s):
    """A monotonic instant ``cap_s`` ahead, pulled in to the runner's remaining time."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 15.0))
    return time.monotonic() + span


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the refused ``call``; an accepted call fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _key_policy(account, extra=()):
    """A key policy that delegates to IAM in this account, plus ``extra`` statements."""
    root = {"Sid": "AccountRoot", "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:*", "Resource": "*"}
    return json.dumps({"Version": "2012-10-17", "Statement": [root, *extra]})


def _topic_gone(ctx, sns, arn):
    """Delete the topic and poll until SNS no longer finds it, so its key outlives it."""
    sns.delete_topic(TopicArn=arn)
    stop = _deadline(ctx, 60.0)
    while True:
        try:
            sns.get_topic_attributes(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFound":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the encrypted topic is still readable after its delete")
        time.sleep(2)


def _queue_gone(sqs, url):
    """Delete the receiving queue."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_QUEUE:
            raise


def _group_gone(ctx, asg, name):
    """Force-delete the group and poll until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        # Auto Scaling answers an unknown group with ValidationError naming it as not found.
        if err["Code"] != "ValidationError" or "not found" not in err.get("Message", ""):
            raise
    stop = _deadline(ctx, 240.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > stop:
            raise AssertionError("the group is still described after its forced delete")
        time.sleep(2)


def _empty_group(ctx, ec2, asg):
    """A group at zero capacity in a subnet of its own VPC; nothing is ever launched."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available zone is reported in the Region"
    vpc = ec2.create_vpc(CidrBlock="10.61.4.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.4.0/28", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-ekhook-lt-"),
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.nano"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template),
                             "InvalidLaunchTemplateId.NotFound"))
    name = ctx.unique_name("sim2real-xsvc-ekhook-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, Tags=[{**_TAG, "PropagateAtLaunch": False}])
    ctx.on_cleanup(lambda: _group_gone(ctx, asg, name))
    return name


def _hook_with_backoff(asg, hook):
    """PutLifecycleHook, retried with backoff only while its test message cannot be published
    yet: a role or key policy just written takes a moment to become effective."""
    pause = 2.0
    for attempt in range(10):
        try:
            return asg.put_lifecycle_hook(**hook)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationError" or not err["Message"].startswith(
                    _NOT_PUBLISHED):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("PutLifecycleHook was never accepted")


def _test_notes(sqs, url, group):
    """One receive: ``(topic_arn, note)`` for each test notification about ``group``."""
    found = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        envelope = json.loads(msg["Body"])
        note = json.loads(envelope.get("Message", "{}"))
        if (note.get("Event"), note.get("AutoScalingGroupName")) == (_TEST_EVENT, group):
            found.append((envelope.get("TopicArn"), note))
    return found


def _wait_for_topic(ctx, sqs, url, group, topic_arn):
    """``(seconds, note)`` once a test notification about ``group`` arrives through the topic."""
    start = time.monotonic()
    stop = _deadline(ctx, 120.0)
    while True:
        for via, note in _test_notes(sqs, url, group):
            if via == topic_arn:
                return time.monotonic() - start, note
        if time.monotonic() > stop:
            raise AssertionError("no test notification for the group arrived through the topic")
        time.sleep(1)


def _arrivals_over(sqs, url, group, latency_s):
    """Topics of every test notification about ``group`` over ``max(10, 3 * latency_s)`` s."""
    stop = time.monotonic() + max(10.0, 3.0 * latency_s)
    via = []
    while True:
        via.extend(arn for arn, _ in _test_notes(sqs, url, group))
        if time.monotonic() >= stop:
            return via
        time.sleep(1)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutLifecycleHook refuses an SNS topic encrypted with a customer key whose key policy does
    not name the hook's role; once the key policy names it, the same call is accepted and its
    test notification reaches a subscribed queue through the encrypted topic.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")

    key_id = kms.create_key(Description="sim2real-xsvc-ekhook topic key",
                            Policy=_key_policy(ctx.account),
                            Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
                            )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key_id,
                                                               PendingWindowInDays=7),
                             "NotFoundException"))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ekhook-q-"),
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(lambda: _queue_gone(sqs, url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    open_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-ekhook-open-"),
                                Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=open_arn), "NotFound"))
    sealed_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-ekhook-sealed-"),
                                  Attributes={"KmsMasterKeyId": key_arn},
                                  Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: _topic_gone(ctx, sns, sealed_arn), "NotFound"))

    delivery = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": [open_arn, sealed_arn]}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(delivery)})
    for topic in (open_arn, sealed_arn):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    role_name = ctx.unique_name("sim2real-xsvc-ekhook-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    publish = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sns:Publish", "Resource": [open_arn, sealed_arn]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="topic-publish",
                        PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name,
                                                            PolicyName="topic-publish"),
                             "NoSuchEntity"))

    group = _empty_group(ctx, ec2, asg)

    # Positive control: the role publishes through the unencrypted topic to the queue.
    _hook_with_backoff(asg, {
        "AutoScalingGroupName": group, "LifecycleHookName": "via-open-topic",
        "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING",
        "NotificationTargetARN": open_arn, "RoleARN": role_arn})
    latency, control = _wait_for_topic(ctx, sqs, url, group, open_arn)
    assert control.get("AccountId") == ctx.account, (
        "the control's test notification should carry the group's own account")

    sealed_hook = {
        "AutoScalingGroupName": group, "LifecycleHookName": "via-sealed-topic",
        "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
        "NotificationTargetARN": sealed_arn, "RoleARN": role_arn}
    got = _refusal(lambda: asg.put_lifecycle_hook(**sealed_hook))
    expected = ("ValidationError",
                f"{_NOT_PUBLISHED} {sealed_arn} using IAM role {role_arn}. Please check your "
                f"target and role configuration and try to put lifecycle hook again.")
    assert got == expected, (
        f"a key policy that does not name the role should refuse the hook as an unpublishable "
        f"test message; got code {got[0]!r} and a {len(got[1])}-character message "
        f"{'equal' if got[1] == expected[1] else 'differing'} from the expected one")

    names = [h["LifecycleHookName"] for h in asg.describe_lifecycle_hooks(
        AutoScalingGroupName=group)["LifecycleHooks"]]
    assert names == ["via-open-topic"], f"the refused hook must not be stored: {names!r}"
    late = _arrivals_over(sqs, url, group, latency)
    assert sealed_arn not in late, (
        f"no test notification may arrive through the encrypted topic while the hook is "
        f"refused; {late.count(sealed_arn)} did")

    # Restore: the key policy names the role, and the identical call is accepted and delivers.
    use_key = {"Sid": "HookRoleUsesKey", "Effect": "Allow", "Principal": {"AWS": role_arn},
               "Action": ["kms:GenerateDataKey*", "kms:Decrypt"], "Resource": "*"}
    pause = 2.0
    for attempt in range(8):
        try:
            kms.put_key_policy(KeyId=key_id, PolicyName="default",
                               Policy=_key_policy(ctx.account, [use_key]))
            break
        except ClientError as exc:
            # A just-created role can be refused as a principal until IAM has propagated it.
            if attempt == 7 or exc.response["Error"]["Code"] != "MalformedPolicyDocumentException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    _hook_with_backoff(asg, sealed_hook)
    _, note = _wait_for_topic(ctx, sqs, url, group, sealed_arn)
    assert note.get("AccountId") == ctx.account, (
        "the test notification read through the encrypted topic should carry the group's account")

    attrs = sns.get_topic_attributes(TopicArn=sealed_arn)["Attributes"]
    assert attrs.get("KmsMasterKeyId") == key_arn, (
        "the delivering topic should still be encrypted with the check's own key")
    hooks = {h["LifecycleHookName"]: h["NotificationTargetARN"]
             for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]}
    assert hooks == {"via-open-topic": open_arn, "via-sealed-topic": sealed_arn}, (
        f"both hooks should be stored with their own topics: {sorted(hooks)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
