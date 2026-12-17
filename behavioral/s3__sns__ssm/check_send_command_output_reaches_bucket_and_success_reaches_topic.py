"""send-command-output-reaches-bucket-and-success-reaches-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-output-reaches-bucket-and-success-reaches-topic"
GROUP = "run-command-delivery"
SERVICES = ["s3", "sns", "ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TRUST = "sts:AssumeRole"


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
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": _TRUST}]}),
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "plane:data", "dp:api", "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A command sent with no MaxConcurrency reports 50, writes the instance's stdout to the named
    bucket and prefix, and publishes a Success command summary naming that bucket to its topic.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-sns-notifications.html
    """
    s3, sns, sqs = ctx.client("s3"), ctx.client("sns"), ctx.client("sqs")
    ssm, iam, ec2 = ctx.client("ssm"), ctx.client("iam"), ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-xsvc-rcout-")
    node = ctx.unique_name("sim2real-xsvc-rcnode-")
    notifier = ctx.unique_name("sim2real-xsvc-rcsns-")
    doc = ctx.unique_name("sim2real-xsvc-rcdoc-")
    marker = ctx.unique_name("printed-")
    prefix = "run-output"

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    topic = sns.create_topic(Name=notifier, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    queue = sqs.create_queue(QueueName=notifier, tags={"sim2real": CHECK})["QueueUrl"]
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

    publisher = _role(ctx, iam, notifier, "ssm.amazonaws.com",
                      [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}])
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

    command = ssm.send_command(
        InstanceIds=[instance_id], DocumentName=doc, TimeoutSeconds=600,
        OutputS3BucketName=bucket, OutputS3KeyPrefix=prefix, ServiceRoleArn=publisher,
        NotificationConfig={"NotificationArn": topic, "NotificationEvents": ["Success"],
                            "NotificationType": "Command"},
    )["Command"]
    command_id = command["CommandId"]
    assert command["MaxConcurrency"] == "50", (
        f"a command sent without MaxConcurrency reports {command['MaxConcurrency']!r}, expected '50'"
    )

    deadline = time.monotonic() + 300
    while True:
        try:
            result = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            result = {"Status": "Pending"}
        if result["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the command never finished: {result['Status']!r}")
        time.sleep(2)
    assert result["Status"] == "Success", f"the command ended {result['Status']!r}"

    deadline = time.monotonic() + 120
    while True:
        keys = [o["Key"] for o in s3.list_objects_v2(
            Bucket=bucket, Prefix=f"{prefix}/{command_id}/{instance_id}/").get("Contents", [])]
        stdout = [k for k in keys if k.endswith("/stdout")]
        if stdout:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no stdout object under the command's prefix; keys: {keys!r}")
        time.sleep(2)
    assert len(stdout) == 1, f"expected one stdout object for the single step, found {stdout!r}"
    body = s3.get_object(Bucket=bucket, Key=stdout[0])["Body"].read().decode()
    assert body.strip() == marker, f"the stdout object holds {body!r}, expected the echoed marker"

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
            raise AssertionError("no command summary for the command reached the topic's queue")
    got = {(s.get("status"), s.get("documentName"), s.get("outputS3BucketName"),
            s.get("outputS3KeyPrefix"), tuple(s.get("instanceIds") or ())) for s in summaries}
    assert got == {("Success", doc, bucket, prefix, (instance_id,))}, (
        f"the command summaries read {got!r}; expected one Success summary naming the document, "
        f"the output bucket and prefix, and the instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
