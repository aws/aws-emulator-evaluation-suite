"""lifecycle-hook-refused-while-the-queue-policy-denies-its-role-and-accepted-once-removed."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-refused-while-the-queue-policy-denies-its-role-and-accepted-once-removed"
GROUP = "notification-target"
SERVICES = ["autoscaling", "sqs"]

_LABEL = "asg-hook-queue-deny"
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
    vpc_id = ec2.create_vpc(CidrBlock="10.72.5.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.5.0/27",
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



def _is_test(body, group):
    """Whether ``body`` is the Auto Scaling test notification for ``group``."""
    return (body.get("Event") == "autoscaling:TEST_NOTIFICATION"
            and body.get("AutoScalingGroupName") == group)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A queue policy that explicitly denies the hook's role SendMessage overrides the role's own
    allow: PutLifecycleHook is refused and stores nothing until the policy is removed.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-basic-examples-of-sqs-policies.html
    """
    asg = ctx.client("autoscaling")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-asgdeny-")
    denied_name = ctx.unique_name("sim2real-xsvc-asgq-denied-")
    open_name = ctx.unique_name("sim2real-xsvc-asgq-open-")
    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoSendFromTheHookRole", "Effect": "Deny",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sqs:SendMessage", "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{denied_name}",
        "Condition": {"ArnEquals": {
            "aws:PrincipalArn": f"arn:aws:iam::{ctx.account}:role/{role_name}"}}}]}
    # The deny is in place from creation, well before the role exists or can be used.
    denied_url = sqs.create_queue(QueueName=denied_name, Attributes={"Policy": json.dumps(deny)},
                                  tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=denied_url), _NO_QUEUE))
    open_url = sqs.create_queue(QueueName=open_name, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=open_url), _NO_QUEUE))
    denied_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{denied_name}"
    open_arn = sqs.get_queue_attributes(
        QueueUrl=open_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:GetQueueUrl"],
        "Resource": [denied_arn, open_arn]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="queue-send",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name,
                                                        PolicyName="queue-send"), "NoSuchEntity"))
    group = _zero_capacity_group(ctx, asg, ec2, _subnet(ctx, ec2))
    hook = {"AutoScalingGroupName": group, "RoleARN": role_arn,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING"}

    # Control: the same role reaches the queue its policy allows and nothing denies.
    _hook_after_role_settles(asg, LifecycleHookName="open-hook", NotificationTargetARN=open_arn,
                             **hook)
    seen = _drain_until(ctx, sqs, open_url, lambda b: any(_is_test(x, group) for x in b), 120.0)
    assert [x for x in seen if _is_test(x, group)] == [seen[0]] and len(seen) == 1, (
        f"the allowed queue should hold exactly one test notification, got {seen!r}")

    got = _refused(lambda: asg.put_lifecycle_hook(
        LifecycleHookName="denied-hook", NotificationTargetARN=denied_arn, **hook))
    masked = (got[0], got[1].replace(denied_arn, "<queue-arn>").replace(role_arn, "<role-arn>"))
    want = ("ValidationError", "Unable to publish test message to notification target "
            "<queue-arn> using IAM role <role-arn>" + _TAIL)
    assert masked == want, f"the denied queue should be refused with {want!r}, got {masked!r}"
    names = sorted(h["LifecycleHookName"] for h in
                   asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"])
    assert names == ["open-hook"], f"the refused hook must not be stored; hooks are {names!r}"
    # The allowed queue already showed the test delivery arrives before PutLifecycleHook returns.
    stray = sqs.receive_message(QueueUrl=denied_url, MaxNumberOfMessages=10,
                                WaitTimeSeconds=10).get("Messages", [])
    assert stray == [], (
        f"the denied queue must receive nothing while refused, got {len(stray)} message(s)")

    sqs.set_queue_attributes(QueueUrl=denied_url, Attributes={"Policy": ""})
    policy = sqs.get_queue_attributes(QueueUrl=denied_url,
                                      AttributeNames=["Policy"]).get("Attributes", {})
    assert "Policy" not in policy, f"the queue policy should be gone, read back {policy!r}"
    # Removing the policy takes effect eventually, so the identical call is retried while refused.
    _hook_after_role_settles(asg, LifecycleHookName="denied-hook",
                             NotificationTargetARN=denied_arn, **hook)
    late = _drain_until(ctx, sqs, denied_url, lambda b: any(_is_test(x, group) for x in b), 120.0)
    assert len(late) == 1 and _is_test(late[0], group), (
        "once the deny is removed, the first and only message the queue ever yields should be "
        f"one test notification for the group, got {late!r}")
    stored = {h["LifecycleHookName"]: h.get("NotificationTargetARN") == denied_arn for h in
              asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]}
    assert stored == {"open-hook": False, "denied-hook": True}, (
        f"both hooks should now be stored, the second on the formerly denied queue: {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
