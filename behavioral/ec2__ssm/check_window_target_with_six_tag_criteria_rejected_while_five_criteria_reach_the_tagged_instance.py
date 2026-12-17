"""window-target-with-six-tag-criteria-rejected-while-five-criteria-reach-the-tagged-instance."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "window-target-with-six-tag-criteria-rejected-while-five-criteria-reach-the-tagged-instance"
GROUP = "maintenance-windows"
SERVICES = ["ec2", "ssm"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_KEYS = [f"sim2real-mw-k{i}" for i in range(1, 7)]
_ONLINE_S = 600.0
_RUN_S = 600.0
_GONE_S = 300.0
_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _poll(ctx, read, done, what: str, cap_s: float):
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _role(ctx, iam, name: str, service: str) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _criteria(keys: list[str], value: str) -> list[dict]:
    return [{"Key": f"tag:{k}", "Values": [value]} for k in keys]


def _window_targets(ssm, window: str) -> list[dict]:
    return [t for page in ssm.get_paginator("describe_maintenance_window_targets").paginate(
        WindowId=window) for t in page["Targets"]]


def _terminate(ctx, ec2, ids: list[str]) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _poll(ctx, lambda: [i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)[
        "Reservations"] for i in r["Instances"]],
        lambda states: all(s == "terminated" for s in states), "instance termination", _GONE_S)


# timing:real-time — schedule: 150 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control",
      "timing:real-time", "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A window target of six tag criteria is refused and adds nothing; five criteria, all of
    which the instance carries, register and the window's Run Command task runs on it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/mw-cli-tutorial-targets-examples.html
    """
    ssm, ec2, iam = ctx.client("ssm"), ctx.client("ec2"), ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-mwtag-")
    marker = base.rsplit("-", 1)[1]

    host_role = f"{base}-host"
    _role(ctx, iam, host_role, "ec2.amazonaws.com")
    policy = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    iam.attach_role_policy(RoleName=host_role, PolicyArn=policy)
    ctx.on_cleanup(_gone_ok(lambda: iam.detach_role_policy(RoleName=host_role, PolicyArn=policy),
                            "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=host_role,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=host_role),
                            "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=host_role, RoleName=host_role)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=host_role, RoleName=host_role), "NoSuchEntity"))

    task_role = f"{base}-task"
    task_arn = _role(ctx, iam, task_role, "ssm.amazonaws.com")
    iam.put_role_policy(RoleName=task_role, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ssm:SendCommand", "ssm:CancelCommand", "ssm:ListCommands",
            "ssm:ListCommandInvocations", "ssm:GetCommandInvocation"]}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=task_role, PolicyName="send"),
                            "NoSuchEntity"))

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    group = ec2.create_security_group(
        GroupName=base, Description="managed host, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=group),
                            "InvalidGroup.NotFound"))

    ami = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    hosts: list[str] = []
    ctx.on_cleanup(lambda: hosts and _terminate(ctx, ec2, list(hosts)))
    for attempt in range(8):
        try:
            hosts.append(ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group],
                IamInstanceProfile={"Name": host_role}, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": base},
                    *({"Key": k, "Value": marker} for k in _KEYS)]}],
            )["Instances"][0]["InstanceId"])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    host = hosts[0]

    _poll(ctx, lambda: ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [host]}])["InstanceInformationList"],
        lambda rows: any(r.get("PingStatus") == "Online" for r in rows),
        "the instance becoming a managed node", _ONLINE_S)

    start = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150))
    window = ssm.create_maintenance_window(
        Name=base, Schedule=f"at({start.strftime('%Y-%m-%dT%H:%M:00')})", ScheduleTimezone="UTC",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_maintenance_window(WindowId=window),
                            "DoesNotExistException"))

    six = _criteria(_KEYS, marker)
    got = _refusal(lambda: ssm.register_target_with_maintenance_window(
        WindowId=window, ResourceType="INSTANCE", Targets=six))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'targets' failed to "
        "satisfy constraint: Member must have length less than or equal to 5")), (
        f"a target of six tag criteria answered {got!r}"
    )
    assert _window_targets(ssm, window) == [], "the refused registration left a window target"

    target = ssm.register_target_with_maintenance_window(
        WindowId=window, ResourceType="INSTANCE", Targets=six[:5])["WindowTargetId"]
    listed = _window_targets(ssm, window)
    assert [(t["WindowTargetId"], t["Targets"]) for t in listed] == [(target, six[:5])], (
        f"the window lists targets {[t['Targets'] for t in listed]!r}"
    )
    ssm.register_task_with_maintenance_window(
        WindowId=window, TaskArn="AWS-RunShellScript", TaskType="RUN_COMMAND",
        Targets=[{"Key": "WindowTargetIds", "Values": [target]}], ServiceRoleArn=task_arn,
        MaxConcurrency="1", MaxErrors="0", Priority=1,
        TaskInvocationParameters={"RunCommand": {"Parameters": {"commands": [f"echo {marker}"]}}},
    )

    runs = _poll(ctx, lambda: ssm.describe_maintenance_window_executions(WindowId=window)[
        "WindowExecutions"], lambda rows: any(r["Status"] in _DONE for r in rows),
        "the window's one execution", _RUN_S)
    assert [r["Status"] for r in runs] == ["SUCCESS"], f"window executions {runs!r}"
    run_id = runs[0]["WindowExecutionId"]
    tasks = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=run_id)[
        "WindowExecutionTaskIdentities"]
    assert len(tasks) == 1, f"the execution ran {len(tasks)} task(s)"
    invocations = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=run_id, TaskId=tasks[0]["TaskExecutionId"])["WindowExecutionTaskInvocationIdentities"]
    sent = [(i["Status"], json.loads(i["Parameters"]).get("targets")) for i in invocations]
    assert sent == [("SUCCESS", [{"targetKey": c["Key"], "targetValues": c["Values"]}
                                 for c in six[:5]])], f"task invocations (status, targets) {sent!r}"
    command = invocations[0]["ExecutionId"]
    reached = [i["InstanceId"] for page in ssm.get_paginator("list_command_invocations").paginate(
        CommandId=command) for i in page["CommandInvocations"]]
    assert reached == [host], f"the window's command reached {len(reached)} node(s), not the tagged one"
    out = ssm.get_command_invocation(CommandId=command, InstanceId=host)
    assert out["StandardOutputContent"] == f"{marker}\n", (
        f"the command on the tagged instance printed {out['StandardOutputContent']!r}"
    )

    _terminate(ctx, ec2, list(hosts))
    hosts.clear()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
