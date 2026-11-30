"""lifecycle-hook-sns-target-without-role-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-sns-target-without-role-arn-rejected"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "sns", "sqs"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRANSITION = "autoscaling:EC2_INSTANCE_LAUNCHING"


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
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drain(sqs, url: str) -> list[dict]:
    """One long-poll batch, each message deleted and its SNS envelope parsed."""
    out = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _wait_for_group_gone(autoscaling, name: str) -> None:
    """Poll until the group no longer describes, so nothing it uses is deleted under it."""
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        groups = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
        if not groups["AutoScalingGroups"]:
            return
        time.sleep(2)
    raise AssertionError(f"auto scaling group {name!r} still described 240 s after its delete")


def _delete_group(autoscaling, name: str) -> None:
    autoscaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for_group_gone(autoscaling, name)


def _network(ctx, ec2, tag) -> str:
    """A tagged VPC with one subnet in an available zone; returns the subnet id."""
    vpc = ec2.create_vpc(
        CidrBlock="10.42.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )[0]
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.42.0.0/26",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    return subnet


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A new lifecycle hook naming an SNS topic is refused without RoleARN and stored nowhere;
    the identical call with a role that may publish is accepted, and the hook's test
    notification reaches the topic's queue subscriber naming the group.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutLifecycleHook.html
    """
    autoscaling = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    base = ctx.unique_name("sim2real-xsvc-lch-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(QueueName=base, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    topic_arn = sns.create_topic(Name=base, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
                        }
                    ],
                }
            )
        },
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    role_name = base
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "autoscaling.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="publish-to-hook-topic",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish-to-hook-topic"),
            "NoSuchEntity",
        )
    )

    subnet = _network(ctx, ec2, tag)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=base,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    group = base
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=group,
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(autoscaling, group))

    hook = "refused-then-accepted"
    hook_args = {
        "LifecycleHookName": hook,
        "AutoScalingGroupName": group,
        "LifecycleTransition": _TRANSITION,
        "NotificationTargetARN": topic_arn,
        "HeartbeatTimeout": 300,
        "DefaultResult": "CONTINUE",
    }

    # The one broken thing: RoleARN is left out of a new hook that names an SNS topic.
    got = _refusal(lambda: autoscaling.put_lifecycle_hook(**hook_args))
    assert got == (
        "ValidationError",
        "'RoleARN' parameter required when 'NotificationTargetARN' parameter is specified",
    ), (
        f"a new hook with an SNS target and no RoleARN was refused with {got!r}"
    )
    stored = autoscaling.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    assert stored == [], f"the refused hook was stored anyway: {stored!r}"

    # Restore: the identical call with the role. A fresh role can take a few seconds before
    # Auto Scaling may assume it, which surfaces as a refused test publish.
    delay = 2.0
    for attempt in range(10):
        try:
            autoscaling.put_lifecycle_hook(RoleARN=role_arn, **hook_args)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)

    stored = autoscaling.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    assert [(h["LifecycleHookName"], h["NotificationTargetARN"], h["RoleARN"]) for h in stored] == [
        (hook, topic_arn, role_arn)
    ], f"the accepted hook reads back as {stored!r}"

    # The test notification is the far-end proof that the role was used to publish.
    deadline = time.monotonic() + 120
    tests: list[dict] = []
    while not tests and time.monotonic() < deadline:
        for env in _drain(sqs, queue_url):
            body = json.loads(env["Message"])
            if body.get("Event") == "autoscaling:TEST_NOTIFICATION":
                tests.append((env, body))
    assert tests, "no autoscaling:TEST_NOTIFICATION reached the queue within 120 s"
    env, body = tests[0]
    assert env["TopicArn"] == topic_arn, (
        f"the test notification came through {env['TopicArn']!r}, not the hook's topic"
    )
    seen = (body.get("Service"), body.get("AutoScalingGroupName"), body.get("AccountId"))
    assert seen == ("AWS Auto Scaling", group, ctx.account), (
        f"the test notification's Service, AutoScalingGroupName and AccountId are {seen!r}, "
        f"expected ('AWS Auto Scaling', {group!r}, the caller's account)"
    )
    group_arn = body.get("AutoScalingGroupARN", "")
    prefix = f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:autoScalingGroup:"
    assert group_arn.startswith(prefix) and group_arn.endswith(
        f":autoScalingGroupName/{group}"
    ), f"the test notification's AutoScalingGroupARN has the wrong shape: {group_arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
