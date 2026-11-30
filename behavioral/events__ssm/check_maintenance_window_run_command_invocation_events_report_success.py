"""maintenance-window-run-command-invocation-events-report-success."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-run-command-invocation-events-report-success"
GROUP = "maintenance-window-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Maintenance Window Task Target Invocation State-change Notification"
_LABEL = "maintenance-window-run-command-events"
_RUN_COMMAND_STATES = {"CANCELLED", "CANCELLING", "FAILED", "IN_PROGRESS", "SUCCESS", "TIMED_OUT"}
_FINAL_WINDOW = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_AGENT_ACTIONS = [
    "ssm:UpdateInstanceInformation", "ssm:ListInstanceAssociations", "ssm:ListAssociations",
    "ssm:DescribeAssociation", "ssm:GetDocument", "ssm:DescribeDocument",
    "ssm:UpdateInstanceAssociationStatus", "ssm:PutInventory", "ssm:PutComplianceItems",
    "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
    "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel",
    "ec2messages:AcknowledgeMessage", "ec2messages:DeleteMessage", "ec2messages:FailMessage",
    "ec2messages:GetEndpoint", "ec2messages:GetMessages", "ec2messages:SendReply",
]


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()`` and re-raises every error but the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, keep: float, least: float = 30.0) -> float:
    """Seconds left for a wait: the runner's remaining time less ``keep``, never under ``least``."""
    left = ctx.time_left()
    return max(least, (left if left is not None else 900.0) - keep)


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _zone_for(ec2, network, itype: str) -> str:
    """A shared-network zone that is available and offers ``itype``."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = [z for z in network.availability_zones if z in offered and z in up]
    assert usable, f"no shared-network zone offers {itype!r}; offered in {sorted(offered)!r}"
    return usable[0]


def _launch(ctx, ec2, image: str, subnet: str, group: str, profile: str) -> str:
    """Launch one tagged instance, retrying while a new instance profile is not yet visible."""
    for attempt in range(8):
        try:
            return ec2.run_instances(
                ImageId=image, InstanceType="t3.nano", MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[group],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _LABEL},
                                                    {"Key": "Name", "Value": profile}]}
                    for kind in ("instance", "volume")
                ],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            if ctx.time_left() is not None and ctx.time_left() < 120:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the instance never launched")


def _inbox(sqs, url: str, window_id: str) -> list:
    """Invocation events for ``window_id`` removed from the queue, as their detail objects."""
    found = []
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
            "Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        event = json.loads(m["Body"])
        if event.get("detail-type") == _DETAIL_TYPE and window_id in json.dumps(event["detail"]):
            found.append(event["detail"])
    return found


# timing:real-time — schedule: 90 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "plane:data", "dp:api",
      "timing:real-time")
def run(ctx) -> None:
    """For a maintenance window Run Command task whose command succeeds, invocation events report
    SUCCESS for the task, and never the COMPLETE other task types report.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    iam, ec2 = ctx.client("iam"), ctx.client("ec2")
    network = ctx.network()

    node_role = ctx.unique_name("sim2real-xsvc-node-")
    task_role = ctx.unique_name("sim2real-xsvc-rctask-")
    doc = ctx.unique_name("sim2real-xsvc-rcdoc-")
    rule = ctx.unique_name("sim2real-xsvc-rcrule-")
    queue = ctx.unique_name("sim2real-xsvc-rcq-")
    window = ctx.unique_name("sim2real-xsvc-rcmw-")
    tag = [{"Key": "sim2real", "Value": _LABEL}]

    def _role(name: str, service: str, policy: dict) -> str:
        made = iam.create_role(RoleName=name, Tags=tag, AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": service}}],
        }))["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
        return made

    _role(node_role, "ec2.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]})
    iam.create_instance_profile(InstanceProfileName=node_role, Tags=tag)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=node_role), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node_role, RoleName=node_role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=node_role, RoleName=node_role), "NoSuchEntity"))

    arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}"
    task_role_arn = _role(task_role, "ssm.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ssm:SendCommand",
         "Resource": [f"{arn}:document/{doc}", f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["ssm:ListCommands", "ssm:ListCommandInvocations", "ssm:GetCommandInvocation",
                    "ssm:CancelCommand"]},
    ]})

    ssm.create_document(Name=doc, DocumentType="Command", DocumentFormat="JSON", Tags=tag,
                        Content=json.dumps({
                            "schemaVersion": "2.2", "description": "Prints one line.",
                            "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                                           "inputs": {"runCommand": ["echo window-task-ran"]}}],
                        }))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    rule_arn = events.put_rule(
        Name=rule, Tags=tag,
        EventPattern=json.dumps({"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Principal": {"Service": "events.amazonaws.com"},
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {put!r}"

    group = ec2.create_security_group(
        GroupName=window, Description="sim2real outbound only", VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group),
                             "InvalidGroup.NotFound"))
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    subnet = network.subnets[_zone_for(ec2, network, "t3.nano")]
    instance_id = _launch(ctx, ec2, image, subnet, group, node_role)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    deadline = time.monotonic() + _remaining(ctx, 420.0, 60.0)
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if info and info[0]["PingStatus"] == "Online":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the instance never came online as a managed node: {info!r}")
        time.sleep(2)

    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=90)
    window_id = ssm.create_maintenance_window(
        Name=window, Schedule=f"at({start:%Y-%m-%dT%H:%M:%S})", ScheduleTimezone="UTC",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=True, Tags=tag,
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                             "DoesNotExistException"))
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=doc, TaskType="RUN_COMMAND", ServiceRoleArn=task_role_arn,
        Targets=[{"Key": "InstanceIds", "Values": [instance_id]}],
        MaxConcurrency="1", MaxErrors="0", Priority=1, Name="say",
        TaskInvocationParameters={"RunCommand": {"DocumentVersion": "$DEFAULT",
                                                 "TimeoutSeconds": 60}},
    )

    deadline = time.monotonic() + _remaining(ctx, 150.0)
    details: list = []
    runs: list = []
    while True:
        runs = ssm.describe_maintenance_window_executions(WindowId=window_id)["WindowExecutions"]
        details += _inbox(sqs, url, window_id)
        if runs and runs[0]["Status"] in _FINAL_WINDOW:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the window never finished a run; executions: {runs!r}")
        time.sleep(2)
    assert [r["Status"] for r in runs] == ["SUCCESS"], f"the window's runs ended {runs!r}"

    run_id = runs[0]["WindowExecutionId"]
    tasks = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=run_id)[
        "WindowExecutionTaskIdentities"]
    assert [t["Status"] for t in tasks] == ["SUCCESS"], f"the window's task ran as {tasks!r}"
    calls = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=run_id, TaskId=tasks[0]["TaskExecutionId"]
    )["WindowExecutionTaskInvocationIdentities"]
    assert [(c["TaskType"], c["Status"]) for c in calls] == [("RUN_COMMAND", "SUCCESS")], (
        f"the task invocation reads {calls!r}, expected one successful Run Command invocation"
    )
    output = ssm.get_command_invocation(CommandId=calls[0]["ExecutionId"], InstanceId=instance_id)
    assert (output["Status"], output["StandardOutputContent"].strip()) == (
        "Success", "window-task-ran"
    ), f"the command on the instance ended {output['Status']!r} printing {output['StandardOutputContent']!r}"

    # Keep reading after the first SUCCESS until the queue has stayed empty for a while, so a
    # COMPLETE sent after it is still seen.
    deadline = time.monotonic() + _remaining(ctx, 90.0)
    newest = time.monotonic()
    while True:
        arrived = _inbox(sqs, url, window_id)
        now = time.monotonic()
        if arrived:
            details += arrived
            newest = now
        succeeded = any(d.get("status") == "SUCCESS" for d in details)
        if succeeded and (now - newest >= 20.0 or now > deadline):
            break
        if now > deadline:
            raise AssertionError(f"no SUCCESS invocation event arrived; events seen: {details!r}")
        time.sleep(1)
    statuses = {d.get("status") for d in details}
    assert statuses <= _RUN_COMMAND_STATES, (
        f"Run Command task invocation events carried statuses {sorted(map(str, statuses))!r}; "
        f"only Run Command states are reported for this task type, never COMPLETE"
    )
    named = {(d.get("window-execution-id"), d.get("task-execution-id"))
             for d in details if d.get("status") == "SUCCESS"}
    assert named == {(run_id, tasks[0]["TaskExecutionId"])}, (
        f"SUCCESS events name window runs and tasks {sorted(map(str, named))!r}, "
        f"expected only the window run and task the API reports"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
