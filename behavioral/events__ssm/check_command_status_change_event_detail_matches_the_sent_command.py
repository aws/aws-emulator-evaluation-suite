"""command-status-change-event-detail-matches-the-sent-command."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-status-change-event-detail-matches-the-sent-command"
GROUP = "run-command-events"
SERVICES = ["events", "ssm"]

_HOST_TYPE = "t3.micro"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_DETAIL_TYPE = "EC2 Command Status-change Notification"
_DOC = {
    "schemaVersion": "2.2",
    "description": "Echo a note.",
    "parameters": {"note": {"type": "String", "default": "none"}},
    "mainSteps": [{"action": "aws:runShellScript", "name": "echoNote",
                   "inputs": {"runCommand": ["echo note={{ note }}"]}}],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, at most every 2 s, within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _left(ctx, share: float, floor: float = 60.0) -> float:
    return max(floor, (ctx.time_left() or 900.0) * share)


def _zone(ec2, zones) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_HOST_TYPE]}])["InstanceTypeOfferings"]}
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = [z for z in zones if z in offered and z in up]
    assert usable, f"no zone of the network offers {_HOST_TYPE}: offered {sorted(offered)!r}"
    return usable[0]


def _end_host(ec2, instance_id: str, budget_s: float) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(budget_s // 2))})


def _drop_profile(iam, name: str) -> None:
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")()


def _drop_role(iam, name: str) -> None:
    _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _launch_managed_host(ctx, ec2, iam, ssm, name: str) -> str:
    """One instance under its own SSM instance profile, returned once its agent is Online."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE)
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _drop_profile(iam, name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)

    net = ctx.network()
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real egress only", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group),
                             "InvalidGroup.NotFound"))
    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    subnet = net.subnets[_zone(ec2, net.availability_zones)]
    tagging = [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                               {"Key": "sim2real", "Value": CHECK}]}
               for kind in ("instance", "volume")]
    instance_id = None
    for attempt in range(8):
        try:
            instance_id = ec2.run_instances(
                ImageId=image, InstanceType=_HOST_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[group], IamInstanceProfile={"Name": name},
                MetadataOptions={"HttpTokens": "required"}, TagSpecifications=tagging,
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile takes a few seconds before RunInstances can resolve it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _end_host(ec2, instance_id, _left(ctx, 0.8, 30.0)))

    def agent():
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        return found[0].get("PingStatus") if found else None

    _until(agent, lambda s: s == "Online", _left(ctx, 0.5), "the agent on the host coming Online")
    return instance_id


def _stamp(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """The command-level status-change event names the command, its document and parameters, and
    carries the requested and expire-after times SSM reports for the same command.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cmdev-")

    ssm.create_document(Name=name, Content=json.dumps(_DOC), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))

    pattern = {"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE],
               "detail": {"document-name": [name]}}
    rule_arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    events.put_targets(Rule=name, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=name, Ids=["q"]),
                             "ResourceNotFoundException"))

    host = _launch_managed_host(ctx, ec2, iam, ssm, name)

    note = ctx.unique_name("n")
    command = ssm.send_command(DocumentName=name, InstanceIds=[host], TimeoutSeconds=600,
                               Parameters={"note": [note]})["Command"]
    command_id = command["CommandId"]

    def finished():
        listed = ssm.list_commands(CommandId=command_id)["Commands"]
        return listed[0] if listed else None

    final = _until(finished, lambda c: c is not None and c["Status"] in
                   ("Success", "Failed", "TimedOut", "Cancelled"), _left(ctx, 0.4), "the command ending")
    assert final["Status"] == "Success", f"the command ended {final['Status']!r}"
    output = ssm.get_command_invocation(CommandId=command_id, InstanceId=host)
    assert output["StandardOutputContent"].strip() == f"note={note}", (
        f"the host printed {output['StandardOutputContent']!r}"
    )

    seen: list[dict] = []

    def success_event():
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        return [e for e in seen if e.get("detail", {}).get("status") == "Success"]

    done = _until(success_event, bool, _left(ctx, 0.5), "a Success status-change event")
    event = done[0]
    detail = event["detail"]
    documented = {"command-id", "document-name", "expire-after", "parameters",
                  "requested-date-time", "status"}
    assert documented <= set(detail), f"the detail lacks {sorted(documented - set(detail))!r}"
    assert (detail["command-id"], detail["document-name"]) == (command_id, name), (
        f"the event names command shape {len(detail['command-id'])!r} and document "
        f"{detail['document-name']!r}, expected document {name!r}"
    )
    assert event["resources"] == [f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/{host}"], (
        f"resources held {len(event['resources'])!r} value(s), expected the host's instance ARN"
    )
    # SSM encodes the parameter map as a JSON string inside the detail.
    assert isinstance(detail["parameters"], str), f"parameters was {detail['parameters']!r}"
    assert json.loads(detail["parameters"]) == {"note": [note]}, (
        f"parameters decoded to {json.loads(detail['parameters'])!r}"
    )
    assert _stamp(detail["requested-date-time"]) == final["RequestedDateTime"].astimezone(timezone.utc), (
        f"requested-date-time {detail['requested-date-time']!r} differs from ListCommands' "
        f"{final['RequestedDateTime'].isoformat()!r}"
    )
    assert _stamp(detail["expire-after"]) == final["ExpiresAfter"].astimezone(timezone.utc), (
        f"expire-after {detail['expire-after']!r} differs from ListCommands' "
        f"{final['ExpiresAfter'].isoformat()!r}"
    )
    mine = [e for e in seen if e["detail"].get("command-id") == command_id]
    stamps = {(e["detail"]["requested-date-time"], e["detail"]["expire-after"]) for e in mine}
    assert len(mine) == len(seen) and len(stamps) == 1, (
        f"every status-change event for the command carries one pair of times; got {stamps!r}"
    )

    _end_host(ec2, host, _left(ctx, 0.8, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
