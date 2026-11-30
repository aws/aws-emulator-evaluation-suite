"""lifecycle-hook-lambda-target-without-role-receives-test-notification."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-lambda-target-without-role-receives-test-notification"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "lambda"]

_MARK = "ASG-HOOK-PAYLOAD "
_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    f"    print({_MARK!r} + json.dumps(event, default=str))\n"
    "    return {'received': True}\n"
)
_ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _undo(fn, *gone: str):
    """Cleanup wrapper: swallow only the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain_log_group(logs, group: str, budget_s: float = 120.0) -> None:
    """Re-delete ``group`` until three reads in a row find it gone; raise when it never settles."""
    end = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        hit = [
            g
            for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
            if g["logGroupName"] == group
        ]
        if hit:
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > end:
                raise AssertionError(f"{group!r} keeps coming back after {budget_s}s")
            time.sleep(2)


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and wait until DescribeAutoScalingGroups no longer lists it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    end = time.monotonic() + 240
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > end:
            raise AssertionError(f"Auto Scaling group {name!r} still exists after 240s")
        time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hook.py", _SOURCE)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    for i in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="hook.handler",
                Code={"ZipFile": _zip()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** i, 10))
    raise AssertionError("the function's execution role never became assumable")


def _grant_service_linked_role(lam, fn: str, principal: str) -> None:
    """Let the group's service-linked role invoke the function (bounded wait for the role)."""
    for i in range(10):
        try:
            lam.add_permission(
                FunctionName=fn,
                StatementId="asg-lifecycle-hook",
                Action="lambda:InvokeFunction",
                Principal=principal,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** i, 10))
    raise AssertionError("Lambda never accepted the Auto Scaling service-linked role as principal")


def _put_hook(asg, group: str, hook: str, target: str) -> None:
    """PutLifecycleHook with no RoleARN, retried while the new invoke grant propagates."""
    for i in range(8):
        try:
            asg.put_lifecycle_hook(
                AutoScalingGroupName=group,
                LifecycleHookName=hook,
                LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
                NotificationTargetARN=target,
                HeartbeatTimeout=60,
                DefaultResult="ABANDON",
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or i == 7:
                raise
            time.sleep(min(2 ** i, 15))


def _payloads(logs, group: str) -> list:
    """Every logged hook payload, parsed; an absent log group reads as none yet."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{_MARK.strip()}"'
        )
        lines = [e["message"] for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [json.loads(m.split(_MARK, 1)[1]) for m in lines if _MARK in m]


@tags("axis:happy-path", "cap:c3", "concern:e2e", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A launch lifecycle hook may name a Lambda function as its target with no RoleARN, and on
    creation Auto Scaling invokes that function with a test notification naming the group.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    asg = ctx.client("autoscaling")

    role = ctx.unique_name("sim2real-xsvc-asghook-role-")
    fn = ctx.unique_name("sim2real-xsvc-asghook-fn-")
    template = ctx.unique_name("sim2real-xsvc-asghook-lt-")
    group = ctx.unique_name("sim2real-xsvc-asghook-asg-")
    hook = ctx.unique_name("sim2real-xsvc-asghook-")
    tag_spec = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_spec + [{"Key": "Name", "Value": group}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.71.1.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_spec}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag_spec}],
    )
    ctx.on_cleanup(
        _undo(
            lambda: ec2.delete_launch_template(LaunchTemplateName=template),
            "InvalidLaunchTemplateName.NotFoundException",
        )
    )

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=tag_spec
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(
        _undo(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC), "NoSuchEntity")
    )

    log_group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _drain_log_group(logs, log_group))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, group))

    linked_role = (
        f"arn:aws:iam::{ctx.account}:role/aws-service-role/"
        "autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
    )
    _grant_service_linked_role(lam, fn, linked_role)
    _put_hook(asg, group, hook, fn_arn)

    hooks = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    mine = [h for h in hooks if h["LifecycleHookName"] == hook]
    assert len(mine) == 1, f"DescribeLifecycleHooks lists {len(mine)} hooks named as created"
    assert mine[0]["NotificationTargetARN"] == fn_arn, (
        "the hook's NotificationTargetARN is not the function ARN it was created with"
    )
    assert "RoleARN" not in mine[0], f"a hook created without a role reports keys {sorted(mine[0])!r}"

    end = time.monotonic() + 120
    seen = _payloads(logs, log_group)
    while not seen and time.monotonic() < end:
        time.sleep(2)
        seen = _payloads(logs, log_group)
    assert seen, "the function logged no lifecycle-hook payload within 120s of PutLifecycleHook"
    tests = [p for p in seen if isinstance(p, dict) and p.get("Event") == "autoscaling:TEST_NOTIFICATION"]
    assert tests, f"no payload carried Event autoscaling:TEST_NOTIFICATION; keys seen {[sorted(p) for p in seen if isinstance(p, dict)]!r}"
    first = tests[0]
    assert first.get("AutoScalingGroupName") == group, (
        f"the test notification names group {first.get('AutoScalingGroupName')!r}"
    )
    assert first.get("AccountId") == ctx.account, "the test notification names another account"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
