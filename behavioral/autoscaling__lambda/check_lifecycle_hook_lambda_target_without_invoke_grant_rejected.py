"""lifecycle-hook-lambda-target-without-invoke-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-lambda-target-without-invoke-grant-rejected"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "lambda"]

_TRUST_LAMBDA = json.dumps(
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
_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SLR_PATH = "role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"


def _quiet_missing(undo, *codes: str):
    """Cleanup that raises on every failure except the listed not-found codes."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return act


def _purge_logs(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until it is absent on three consecutive reads; else raise."""
    limit = time.monotonic() + budget_s
    streak = 0
    while streak < 3:
        present = any(
            g["logGroupName"] == name
            for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        )
        if present:
            streak = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            streak += 1
        if streak < 3:
            if time.monotonic() > limit:
                raise AssertionError(f"log group {name!r} did not stay deleted in {budget_s}s")
            time.sleep(2)


def _remove_group(asg, name: str) -> None:
    """Force-delete the group, then poll until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    limit = time.monotonic() + 240
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > limit:
            raise AssertionError(f"group {name!r} was still described 240s after its delete")
        time.sleep(2)


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("target.py", "def main(event, context):\n    return 'ok'\n")
    return out.getvalue()


def _new_function(lam, name: str, role_arn: str) -> str:
    for k in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="target.main",
                Code={"ZipFile": _package()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** k, 10))
    raise AssertionError("Lambda kept refusing the freshly created execution role")


def _hook_request(asg, group: str, hook: str, target: str):
    return lambda: asg.put_lifecycle_hook(
        AutoScalingGroupName=group,
        LifecycleHookName=hook,
        LifecycleTransition="autoscaling:EC2_INSTANCE_TERMINATING",
        NotificationTargetARN=target,
        HeartbeatTimeout=60,
        DefaultResult="CONTINUE",
    )


def _refused(fn):
    """``(code, message)`` of the refusal; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted but should have been refused: {answer!r}")


def _hook_names(asg, group: str) -> list:
    hooks = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    return [h["LifecycleHookName"] for h in hooks]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutLifecycleHook targeting a Lambda function whose policy does not let the Auto Scaling
    service-linked role invoke it is refused and creates no hook; after the grant it is accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/prepare-for-lifecycle-notifications.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    asg = ctx.client("autoscaling")

    role = ctx.unique_name("sim2real-xsvc-asgdeny-role-")
    fn = ctx.unique_name("sim2real-xsvc-asgdeny-fn-")
    template = ctx.unique_name("sim2real-xsvc-asgdeny-lt-")
    group = ctx.unique_name("sim2real-xsvc-asgdeny-asg-")
    hook = ctx.unique_name("sim2real-xsvc-asgdeny-")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset + [{"Key": "Name", "Value": group}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_quiet_missing(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.72.4.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _quiet_missing(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )

    image = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tagset}],
    )
    ctx.on_cleanup(
        _quiet_missing(
            lambda: ec2.delete_launch_template(LaunchTemplateName=template),
            "InvalidLaunchTemplateName.NotFoundException",
        )
    )

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_LAMBDA, Tags=tagset
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{fn}"))
    fn_arn = _new_function(lam, fn, role_arn)
    ctx.on_cleanup(
        _quiet_missing(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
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
    ctx.on_cleanup(lambda: _remove_group(asg, group))

    put = _hook_request(asg, group, hook, fn_arn)
    got = _refused(put)
    want = (
        "ValidationError",
        f"Unable to publish test message to notification target {fn_arn}. "
        "Please check your target configuration and try to put lifecycle hook again.",
    )
    assert got == want, (
        f"a hook whose function lacks an invoke grant was refused with {got!r}"
    )
    assert hook not in _hook_names(asg, group), "the refused PutLifecycleHook still left a hook"

    for k in range(10):
        try:
            lam.add_permission(
                FunctionName=fn,
                StatementId="allow-asg-service-linked-role",
                Action="lambda:InvokeFunction",
                Principal=f"arn:aws:iam::{ctx.account}:{_SLR_PATH}",
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or k == 9:
                raise
            time.sleep(min(2 ** k, 10))

    for k in range(8):
        try:
            put()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or k == 7:
                raise
            time.sleep(min(2 ** k, 15))
    assert hook in _hook_names(asg, group), "after the invoke grant the identical hook was not created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
