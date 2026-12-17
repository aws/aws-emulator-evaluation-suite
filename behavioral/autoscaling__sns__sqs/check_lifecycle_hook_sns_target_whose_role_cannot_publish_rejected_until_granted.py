"""lifecycle-hook-sns-target-whose-role-cannot-publish-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-sns-target-whose-role-cannot-publish-rejected-until-granted"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "sns", "sqs"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _remove_group(asg, name: str, budget_s: float = 600.0) -> None:
    """Force-delete the group and wait until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
            raise
    deadline = time.monotonic() + budget_s
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {name!r} still described after {budget_s}s")
        time.sleep(2)


def _hook(asg, group: str, hook: str, topic: str, role_arn: str) -> dict:
    return asg.put_lifecycle_hook(
        AutoScalingGroupName=group, LifecycleHookName=hook,
        LifecycleTransition="autoscaling:EC2_INSTANCE_TERMINATING",
        NotificationTargetARN=topic, RoleARN=role_arn, HeartbeatTimeout=300, DefaultResult="CONTINUE",
    )


def _drain(sqs, url: str) -> list:
    """Every SNS envelope one receive returns, deleted after reading."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutLifecycleHook naming an SNS topic is refused while its RoleARN cannot publish to it; once
    the role may publish, the hook is created and the topic delivers autoscaling:TEST_NOTIFICATION.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    asg = ctx.client("autoscaling")

    group = ctx.unique_name("sim2real-xsvc-lhs-asg-")
    hook = ctx.unique_name("sim2real-xsvc-lhs-hook-")
    role = ctx.unique_name("sim2real-xsvc-lhs-role-")
    template = ctx.unique_name("sim2real-xsvc-lhs-lt-")
    queue = ctx.unique_name("sim2real-xsvc-lhs-q-")
    topic_name = ctx.unique_name("sim2real-xsvc-lhs-t-")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic = sns.create_topic(Name=topic_name, Tags=mark)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=mark)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    vpc = ec2.create_vpc(
        CidrBlock="10.87.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.87.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template, LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": mark}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, group))

    got = _error(lambda: _hook(asg, group, hook, topic, role_arn))
    assert got == ("ValidationError", (
        f"Unable to publish test message to notification target {topic} using IAM role {role_arn}. "
        "Please check your target and role configuration and try to put lifecycle hook again."
    )), f"a hook whose role cannot publish answered {got!r}"
    absent = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    assert absent == [], f"the refused hook was created anyway: {len(absent)} hooks"

    iam.put_role_policy(RoleName=role, PolicyName="publish-hook", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish-hook"),
                             "NoSuchEntity"))
    # The grant reaches Auto Scaling only once IAM propagates it; the refusal repeats until then.
    for attempt in range(10):
        try:
            _hook(asg, group, hook, topic, role_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    made = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    view = [(h["LifecycleHookName"], h.get("NotificationTargetARN"), h.get("RoleARN")) for h in made]
    assert view == [(hook, topic, role_arn)], f"the granted hook reads back as {len(view)} hooks"

    deadline = time.monotonic() + 120
    notices: list = []
    while not notices:
        for env in _drain(sqs, url):
            assert env.get("TopicArn") == topic, "a delivery names another topic"
            notices.append(json.loads(env["Message"]))
        if not notices:
            assert time.monotonic() < deadline, "the topic delivered no test notification within 120s"
    tests = [n for n in notices if n.get("Event") == "autoscaling:TEST_NOTIFICATION"]
    assert tests, f"no delivered message carries the test event; keys {[sorted(n) for n in notices]!r}"
    assert tests[0].get("AutoScalingGroupName") == group, (
        f"the test notification names group {tests[0].get('AutoScalingGroupName')!r}"
    )
    assert tests[0].get("AccountId") == ctx.account, "the test notification names another account"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
