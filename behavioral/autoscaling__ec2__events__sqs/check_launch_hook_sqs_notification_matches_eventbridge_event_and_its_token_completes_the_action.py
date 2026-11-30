"""launch-hook-sqs-notification-matches-eventbridge-event-and-its-token-completes-the-action."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-hook-sqs-notification-matches-eventbridge-event-and-its-token-completes-the-action"
GROUP = "event-propagation"
SERVICES = ["autoscaling", "ec2", "events", "sqs"]

_TAG = {"Key": "sim2real", "Value": "launch-hook-parity"}
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_LAUNCH_DEADLINE_S = 600.0
_DETAIL_TYPE = "EC2 Instance-launch Lifecycle Action"
_TRANSITION = "autoscaling:EC2_INSTANCE_LAUNCHING"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]+")
_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The fields the guide lists for an SQS lifecycle notification that the event detail also carries.
_SHARED = ("LifecycleActionToken", "AutoScalingGroupName", "LifecycleHookName", "EC2InstanceId",
           "LifecycleTransition", "NotificationMetadata", "Origin", "Destination")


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


def _queue(ctx, sqs, prefix):
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix),
                           tags={"sim2real": _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    return url, arn["Attributes"]["QueueArn"]


def _subnet(ctx, ec2):
    """A private VPC and one subnet in a zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}: {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.63.0.0/26", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _drop_group(ctx, asg, group):
    """Force-delete the group, terminating its instance, and wait until it is no longer listed."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    deadline = time.monotonic() + _budget_s(ctx, _LAUNCH_DEADLINE_S)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {group} still listed after ForceDelete")
        time.sleep(2)


def _role(ctx, iam, queue_arn):
    """A role Auto Scaling assumes to send lifecycle notifications to the one queue."""
    name = ctx.unique_name("sim2real-xsvc-launchhook-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="notify", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="notify"),
                         "NoSuchEntity"))
    return arn


def _hook(asg, **kwargs):
    """PutLifecycleHook, retried while the new role cannot yet deliver the test message."""
    pause = 2.0
    for attempt in range(10):
        try:
            return asg.put_lifecycle_hook(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationError" or (
                    "Unable to publish test message" not in err["Message"]):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _first(ctx, sqs, url, match, what):
    """Receive and delete until a body ``match`` accepts arrives; return it."""
    deadline = time.monotonic() + _budget_s(ctx, _LAUNCH_DEADLINE_S)
    seen = []
    while time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=5).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            body = json.loads(m["Body"])
            if match(body):
                return body
            seen.append(body)
    raise AssertionError(f"no {what} arrived; other messages were {seen!r}")


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A launch hook's SQS notification carries the same token, group, hook, instance, transition,
    metadata, origin and destination as the EventBridge lifecycle event, and that token completes
    the action so the instance goes InService.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    asg = ctx.client("autoscaling")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    events = ctx.client("events")

    hook_url, hook_arn = _queue(ctx, sqs, "sim2real-xsvc-hookq-")
    bus_url, bus_arn = _queue(ctx, sqs, "sim2real-xsvc-busq-")
    role = _role(ctx, iam, hook_arn)

    subnet = _subnet(ctx, ec2)
    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    lt = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE, "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [_TAG]},
            {"ResourceType": "volume", "Tags": [_TAG]}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                         "InvalidLaunchTemplateId.NotFound"))
    group = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, Tags=[{**_TAG, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, group))
    group_arn = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"][0]["AutoScalingGroupARN"]

    rule = ctx.unique_name("sim2real-xsvc-launchrule-")
    rule_arn = events.put_rule(
        Name=rule, Tags=[_TAG], EventPattern=json.dumps({
            "source": ["aws.autoscaling"], "detail-type": [_DETAIL_TYPE],
            "detail": {"AutoScalingGroupName": [group]}}))["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, Force=True),
                         "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=bus_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": bus_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "busq", "Arn": bus_arn}])
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, Ids=["busq"], Force=True),
                         "ResourceNotFoundException"))

    metadata = f"launch-parity {ctx.unique_name('m-')}"
    hook = "launch-wait"
    _hook(asg, LifecycleHookName=hook, AutoScalingGroupName=group,
          LifecycleTransition=_TRANSITION, NotificationTargetARN=hook_arn, RoleARN=role,
          NotificationMetadata=metadata, HeartbeatTimeout=600, DefaultResult="ABANDON")

    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=1)
    note = _first(ctx, sqs, hook_url, lambda b: b.get("LifecycleTransition") == _TRANSITION,
                  "lifecycle notification on the hook's queue")
    instance = note["EC2InstanceId"]
    assert _INSTANCE_ID.fullmatch(instance), f"EC2InstanceId is not an instance id: {note!r}"
    assert _TOKEN.fullmatch(note["LifecycleActionToken"]), (
        f"LifecycleActionToken is not UUID-shaped: {note!r}")
    # Pending:Wait is the state a launch hook holds the instance in until the action completes.
    waiting = asg.describe_auto_scaling_instances(InstanceIds=[instance])["AutoScalingInstances"]
    assert [(i["AutoScalingGroupName"], i["LifecycleState"]) for i in waiting] == [
        (group, "Pending:Wait")], f"the notified instance should be waiting in {group}: {waiting!r}"

    # The token read from the queue is the one that releases the wait.
    asg.complete_lifecycle_action(
        LifecycleHookName=hook, AutoScalingGroupName=group,
        LifecycleActionToken=note["LifecycleActionToken"], LifecycleActionResult="CONTINUE")
    deadline = time.monotonic() + _budget_s(ctx, _LAUNCH_DEADLINE_S)
    while True:
        rows = asg.describe_auto_scaling_instances(InstanceIds=[instance])["AutoScalingInstances"]
        state = rows[0]["LifecycleState"] if rows else None
        if state == "InService":
            break
        assert time.monotonic() < deadline, f"instance never went InService; last state {state!r}"
        time.sleep(2)

    event = _first(ctx, sqs, bus_url, lambda b: b.get("detail-type") == _DETAIL_TYPE,
                   "EventBridge lifecycle event on the rule's queue")
    detail = event["detail"]
    for key in _SHARED:
        assert key in note and key in detail, (
            f"{key!r} must appear in both: queue notification {note!r}, event detail {detail!r}")
        assert note[key] == detail[key], (
            f"{key!r} differs: queue notification {note[key]!r}, event detail {detail[key]!r}")
    assert (note["AutoScalingGroupName"], note["LifecycleHookName"],
            note["NotificationMetadata"]) == (group, hook, metadata), (
        f"the notification names the wrong group, hook or metadata: {note!r}")
    assert note["AccountId"] == ctx.account == event["account"], (
        f"account fields differ from the caller's: {note['AccountId']!r}, {event['account']!r}")
    assert event["source"] == "aws.autoscaling" and event["resources"] == [group_arn], (
        f"the event should come from aws.autoscaling about the group's ARN: {event!r}")

    reservations = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
    owner = {t["Key"]: t["Value"] for r in reservations for i in r["Instances"]
             for t in i.get("Tags", [])}.get("aws:autoscaling:groupName")
    assert owner == group, f"EC2 should attribute the instance to {group!r}, its tag says {owner!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
