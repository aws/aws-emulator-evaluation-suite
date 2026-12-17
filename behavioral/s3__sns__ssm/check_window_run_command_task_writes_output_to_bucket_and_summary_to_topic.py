"""window-run-command-task-writes-output-to-bucket-and-summary-to-topic."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "window-run-command-task-writes-output-to-bucket-and-summary-to-topic"
GROUP = "run-command-delivery"
SERVICES = ["s3", "sns", "ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TASK_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every object in the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _end_instance(ec2, instance_id: str) -> None:
    """Terminate the instance and wait until it is terminated, so its profile can go."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _role(ctx, iam, name: str, principal: str, statements: list, managed: str | None = None) -> str:
    """A role ``principal`` may assume, with one inline policy and optionally one managed policy."""
    arn = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
        ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                                 "NoSuchEntity"))
    return arn


def _start_node(ctx, ec2, ssm, profile: str, group: str) -> str:
    """Launch one tagged t3.nano on the shared network with ``profile`` and return its id."""
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.nano"]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no shared-network zone offers t3.nano; zones offering it: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    for attempt in range(8):
        try:
            return ec2.run_instances(
                ImageId=image, InstanceType="t3.nano", MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group],
                IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": r, "Tags": [{"Key": "sim2real", "Value": CHECK}]}
                                   for r in ("instance", "volume")],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            # A new instance profile can take a few seconds to become usable by EC2.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the instance was never launched")


def _wait_online(ssm, instance_id: str) -> None:
    """Poll until Systems Manager reports the instance as an online managed node."""
    deadline = time.monotonic() + 480
    while True:
        nodes = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if nodes and nodes[0]["PingStatus"] == "Online":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the instance never became an online managed node: {nodes!r}")
        time.sleep(2)


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "plane:data", "dp:api", "timing:real-time",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A RUN_COMMAND task registered on a one-time window returns a WindowTaskId, and when the window
    runs, the task's command writes the instance's stdout to the bucket and a Success summary to SNS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_RegisterTaskWithMaintenanceWindow.html
    """
    s3, sns, sqs = ctx.client("s3"), ctx.client("sns"), ctx.client("sqs")
    ssm, iam, ec2 = ctx.client("ssm"), ctx.client("iam"), ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-xsvc-mwout-")
    node = ctx.unique_name("sim2real-xsvc-mwnode-")
    runner = ctx.unique_name("sim2real-xsvc-mwtask-")
    doc = ctx.unique_name("sim2real-xsvc-mwdoc-")
    window_name = ctx.unique_name("sim2real-xsvc-mw-")
    marker = ctx.unique_name("window-printed-")
    prefix = "window-output"

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    topic = sns.create_topic(Name=runner, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    queue = sqs.create_queue(QueueName=runner, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    runner_arn = f"arn:aws:iam::{ctx.account}:role/{runner}"
    _role(ctx, iam, runner, "ssm.amazonaws.com", [
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": runner_arn},
        {"Effect": "Allow", "Action": "ssm:SendCommand", "Resource": [
            f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}",
            f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*"]},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ssm:ListCommands", "ssm:ListCommandInvocations", "ssm:GetCommandInvocation"]},
    ])
    _role(ctx, iam, node, "ec2.amazonaws.com", [{
        "Effect": "Allow", "Action": ["s3:PutObject", "s3:GetEncryptionConfiguration"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}], managed=_CORE)
    iam.create_instance_profile(InstanceProfileName=node, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=node),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))

    ssm.create_document(Name=doc, DocumentType="Command", DocumentFormat="JSON", Tags=tag,
                        Content=json.dumps({
                            "schemaVersion": "2.2", "description": "Echo one marker line.",
                            "mainSteps": [{"action": "aws:runShellScript", "name": "echo",
                                           "inputs": {"runCommand": [f"echo {marker}"]}}]}))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    group = ec2.create_security_group(
        GroupName=node, Description="sim2real no inbound", VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group),
                             "InvalidGroup.NotFound"))
    instance_id = _start_node(ctx, ec2, ssm, node, group)
    ctx.on_cleanup(_teardown(lambda: _end_instance(ec2, instance_id),
                             "InvalidInstanceID.NotFound"))
    _wait_online(ssm, instance_id)

    at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=120)
    window_id = ssm.create_maintenance_window(
        Name=window_name, Schedule=f"at({at:%Y-%m-%dT%H:%M:%S})", ScheduleTimezone="UTC",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=True, Tags=tag,
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                             "DoesNotExistException"))
    task_id = ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=doc, TaskType="RUN_COMMAND", ServiceRoleArn=runner_arn,
        Targets=[{"Key": "InstanceIds", "Values": [instance_id]}], Name="echo-marker",
        MaxConcurrency="1", MaxErrors="0", Priority=1,
        TaskInvocationParameters={"RunCommand": {
            "DocumentVersion": "$DEFAULT", "TimeoutSeconds": 300,
            "OutputS3BucketName": bucket, "OutputS3KeyPrefix": prefix,
            "ServiceRoleArn": runner_arn,
            "NotificationConfig": {"NotificationArn": topic, "NotificationEvents": ["Success"],
                                   "NotificationType": "Command"}}},
    )["WindowTaskId"]
    assert _TASK_ID.match(task_id), f"WindowTaskId {task_id!r} is not a 36-character UUID"
    stored = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    rc = stored["TaskInvocationParameters"]["RunCommand"]
    assert (stored["TaskType"], stored["TaskArn"], rc.get("OutputS3BucketName"),
            rc.get("OutputS3KeyPrefix")) == ("RUN_COMMAND", doc, bucket, prefix), (
        f"the registered task reads back as type {stored['TaskType']!r} with output to "
        f"{rc.get('OutputS3BucketName')!r}/{rc.get('OutputS3KeyPrefix')!r}"
    )

    deadline = time.monotonic() + 540
    while True:
        runs = ssm.describe_maintenance_window_executions(WindowId=window_id)["WindowExecutions"]
        if runs and runs[0]["Status"] in _WINDOW_DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the window never finished a run: {runs!r}")
        time.sleep(2)
    assert [r["Status"] for r in runs] == ["SUCCESS"], f"the window ran as {runs!r}"
    execution = runs[0]["WindowExecutionId"]
    done = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=execution)[
        "WindowExecutionTaskIdentities"]
    assert [(t["TaskArn"], t["TaskType"], t["Status"]) for t in done] == [
        (doc, "RUN_COMMAND", "SUCCESS")], f"the window's task executions read {done!r}"
    calls = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=execution, TaskId=done[0]["TaskExecutionId"],
    )["WindowExecutionTaskInvocationIdentities"]
    assert [(c["TaskType"], c["Status"]) for c in calls] == [("RUN_COMMAND", "SUCCESS")], (
        f"expected one successful Run Command invocation of the task, got {calls!r}"
    )
    command_id = calls[0]["ExecutionId"]

    deadline = time.monotonic() + 120
    while True:
        keys = [o["Key"] for o in s3.list_objects_v2(
            Bucket=bucket, Prefix=f"{prefix}/{command_id}/{instance_id}/").get("Contents", [])]
        stdout = [k for k in keys if k.endswith("/stdout")]
        if stdout:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no stdout object under the task command's prefix; keys {keys!r}")
        time.sleep(2)
    body = s3.get_object(Bucket=bucket, Key=stdout[0])["Body"].read().decode()
    assert (len(stdout), body.strip()) == (1, marker), (
        f"the task wrote {len(stdout)} stdout object(s), the first holding {body!r}"
    )

    deadline = time.monotonic() + 300
    summaries: list = []
    while not summaries:
        for msg in sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=10).get("Messages", []):
            sqs.delete_message(QueueUrl=queue, ReceiptHandle=msg["ReceiptHandle"])
            payload = json.loads(msg["Body"])
            if payload.get("commandId") == command_id:
                summaries.append(payload)
        if not summaries and time.monotonic() > deadline:
            raise AssertionError("no summary for the task's command reached the topic's queue")
    got = {(s.get("status"), s.get("documentName"), s.get("outputS3BucketName")) for s in summaries}
    assert got == {("Success", doc, bucket)}, (
        f"the task command's summaries read {got!r}; expected Success naming the document and bucket"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
