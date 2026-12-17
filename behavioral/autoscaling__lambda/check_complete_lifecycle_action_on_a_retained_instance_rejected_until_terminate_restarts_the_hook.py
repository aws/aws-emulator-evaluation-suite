"""complete-lifecycle-action-on-a-retained-instance-rejected-until-terminate-restarts-the-hook."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-lifecycle-action-on-a-retained-instance-rejected-until-terminate-restarts-the-hook"
GROUP = "lifecycle-hooks"
SERVICES = ["autoscaling", "lambda"]

_LAUNCH_WAIT_S = 600
_SEEN = "HOOKSEEN "
_DONE = "HOOKDONE "
_HANDLER = (
    "import json\n"
    "import os\n"
    "import boto3\n"
    "\n"
    "def handler(event, context):\n"
    f"    print({_SEEN!r} + json.dumps(event, default=str))\n"
    "    if event.get('Event') == 'autoscaling:TEST_NOTIFICATION':\n"
    "        return 'test'\n"
    "    result = os.environ['HOOK_RESULT']\n"
    "    boto3.client('autoscaling').complete_lifecycle_action(\n"
    "        AutoScalingGroupName=event['AutoScalingGroupName'],\n"
    "        LifecycleHookName=event['LifecycleHookName'],\n"
    "        LifecycleActionToken=event['LifecycleActionToken'],\n"
    "        LifecycleActionResult=result,\n"
    "    )\n"
    f"    print({_DONE!r} + json.dumps({{'instance': event['EC2InstanceId'], 'result': result,\n"
    "                                      'token': event['LifecycleActionToken']}))\n"
    "    return result\n"
)
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(2)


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


def _usable_zone(ec2, itype: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out network interfaces a terminated instance still releases."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _remove_group(asg, name: str, budget_s: float = 600.0) -> None:
    """Switch retention off, which force-delete requires, then force-delete and wait it out."""
    try:
        asg.update_auto_scaling_group(
            AutoScalingGroupName=name,
            InstanceLifecyclePolicy={"RetentionTriggers": {"TerminateHookAbandon": "terminate"}},
        )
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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="hook.handler",
                Code={"ZipFile": _bundle()}, Timeout=30, Tags={"sim2real": CHECK},
                Environment={"Variables": {"HOOK_RESULT": "ABANDON"}},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _allow_group_role(lam, fn: str, principal: str) -> None:
    """Grant the group's service-linked role lambda:InvokeFunction, retrying until IAM knows it."""
    for attempt in range(10):
        try:
            lam.add_permission(FunctionName=fn, StatementId="lifecycle-hook-invoke",
                               Action="lambda:InvokeFunction", Principal=principal)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))


def _add_hook(asg, group: str, hook: str, target: str) -> None:
    """Add the termination hook, retrying while the invoke grant propagates to Auto Scaling."""
    for attempt in range(8):
        try:
            asg.put_lifecycle_hook(
                AutoScalingGroupName=group, LifecycleHookName=hook,
                LifecycleTransition="autoscaling:EC2_INSTANCE_TERMINATING",
                NotificationTargetARN=target, HeartbeatTimeout=3600, DefaultResult="ABANDON",
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _lines(logs, group: str, mark: str) -> list:
    """Every JSON record the function printed after ``mark``; no log group yet reads as none."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{mark.strip()}"'
        )
        messages = [e["message"] for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [json.loads(m.split(mark, 1)[1]) for m in messages if mark in m]


def _members(asg, group: str) -> dict:
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(found) == 1, f"DescribeAutoScalingGroups returned {len(found)} groups for the name"
    return {i["InstanceId"]: i["LifecycleState"] for i in found[0]["Instances"]}


def _wait_states(ctx, asg, group: str, done, what: str, budget_s: float) -> dict:
    """Poll the group's instance states until ``done(states)`` holds; raise naming ``what``."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    states = _members(asg, group)
    while not done(states):
        assert time.monotonic() < deadline, f"{what} within {budget_s}s; states {states!r}"
        time.sleep(2)
        states = _members(asg, group)
    return states


def _ec2_state(ec2, instance: str) -> str:
    found = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
    return found[0]["Instances"][0]["State"]["Name"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:e2e", "concern:negative-classes",
      "plane:control", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """With TerminateHookAbandon=retain, the Lambda target's ABANDON keeps the instance in
    Terminating:Retained; CompleteLifecycleAction on it is refused until
    TerminateInstanceInAutoScalingGroup starts a new action, whose CONTINUE terminates it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/manage-retained-instances.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-lifecycle-policy.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    asg = ctx.client("autoscaling")

    group = ctx.unique_name("sim2real-xsvc-lhr-asg-")
    hook = ctx.unique_name("sim2real-xsvc-lhr-hook-")
    fn = ctx.unique_name("sim2real-xsvc-lhr-fn-")
    role = ctx.unique_name("sim2real-xsvc-lhr-role-")
    template = ctx.unique_name("sim2real-xsvc-lhr-lt-")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    zone = _usable_zone(ec2, "t3.micro")
    vpc = ec2.create_vpc(
        CidrBlock="10.85.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.85.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))

    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": "t3.micro",
            "TagSpecifications": [{"ResourceType": "instance", "Tags": mark},
                                  {"ResourceType": "volume", "Tags": mark}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": mark}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=mark)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_LOGS_POLICY),
                             "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    group_arn = (f"arn:{partition}:autoscaling:{ctx.region}:{ctx.account}:autoScalingGroup:*:"
                 f"autoScalingGroupName/{group}")
    iam.put_role_policy(RoleName=role, PolicyName="complete-hook", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "autoscaling:CompleteLifecycleAction",
                       "Resource": group_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="complete-hook"),
                             "NoSuchEntity"))

    log_group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
        InstanceLifecyclePolicy={"RetentionTriggers": {"TerminateHookAbandon": "retain"}},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    policy = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"][0].get("InstanceLifecyclePolicy")
    assert policy == {"RetentionTriggers": {"TerminateHookAbandon": "retain"}}, (
        f"the group's instance lifecycle policy reads back as {policy!r}"
    )

    states = _wait_states(ctx, asg, group,
                          lambda st: len(st) == 1 and set(st.values()) == {"InService"},
                          "no instance reached InService", _LAUNCH_WAIT_S)
    instance = next(iter(states))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"instance id has shape {len(instance)} chars"

    linked = (f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/"
              "autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling")
    _allow_group_role(lam, fn, linked)
    _add_hook(asg, group, hook, fn_arn)

    # A retention policy needs a terminate hook defaulting to ABANDON; its hour-long timeout cannot
    # expire here, so the retention comes from the function's own ABANDON, which its log records.
    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=0)
    states = _wait_states(ctx, asg, group,
                          lambda st: st.get(instance) == "Terminating:Retained" or instance not in st,
                          "the scaled-in instance was neither retained nor removed", _LAUNCH_WAIT_S)
    assert states == {instance: "Terminating:Retained"}, (
        f"after the function abandoned the termination the group holds {states!r}"
    )
    for _ in range(3):
        time.sleep(2)
        again = _members(asg, group)
        assert again == {instance: "Terminating:Retained"}, f"the retained instance moved: {again!r}"
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert found["DesiredCapacity"] == 0, f"desired capacity is {found['DesiredCapacity']!r}"
    assert _ec2_state(ec2, instance) == "running", "EC2 does not report the retained instance running"

    got = _error(lambda: asg.complete_lifecycle_action(
        AutoScalingGroupName=group, LifecycleHookName=hook, InstanceId=instance,
        LifecycleActionResult="CONTINUE",
    ))
    assert got == ("ValidationError", f"No active Lifecycle Action found with instance ID {instance}"), (
        f"completing the retained instance's action answered {got!r}"
    )
    held = _members(asg, group)
    assert held == {instance: "Terminating:Retained"}, f"the refused completion moved it: {held!r}"
    assert _ec2_state(ec2, instance) == "running", "the refused completion stopped the instance"

    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"HOOK_RESULT": "CONTINUE"}}
    )
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    asg.terminate_instance_in_auto_scaling_group(InstanceId=instance, ShouldDecrementDesiredCapacity=False)
    _wait_states(ctx, asg, group, lambda st: instance not in st,
                 "the re-terminated instance never left the group", _LAUNCH_WAIT_S)

    deadline = time.monotonic() + _cap(ctx, 300.0)
    state = _ec2_state(ec2, instance)
    while state != "terminated":
        assert time.monotonic() < deadline, f"EC2 still reports the instance {state!r}"
        time.sleep(2)
        state = _ec2_state(ec2, instance)

    deadline = time.monotonic() + _cap(ctx, 120.0)
    done = [d for d in _lines(logs, log_group, _DONE) if d.get("instance") == instance]
    while {d.get("result") for d in done} != {"ABANDON", "CONTINUE"}:
        assert time.monotonic() < deadline, (
            f"the function recorded results {sorted({d.get('result') for d in done})!r}"
        )
        time.sleep(2)
        done = [d for d in _lines(logs, log_group, _DONE) if d.get("instance") == instance]
    tokens = {d["result"]: d.get("token") for d in done}
    assert all(_TOKEN.fullmatch(t or "") for t in tokens.values()), "a completion token is not a UUID"
    assert tokens["ABANDON"] != tokens["CONTINUE"], (
        "the second termination reused the first lifecycle action's token"
    )

    _remove_group(asg, group, budget_s=_cap(ctx, 600.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
