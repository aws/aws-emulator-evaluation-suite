"""rule-run-command-target-runs-the-document-on-the-tagged-host."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-run-command-target-runs-the-document-on-the-tagged-host"
GROUP = "run-command-target"
SERVICES = ["events", "ssm"]

_HOST_TYPE = "t3.micro"
_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_DOC = {
    "schemaVersion": "2.2",
    "description": "Print the note it is given.",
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


def _launch_managed_host(ctx, ec2, iam, ssm, name: str, mark: tuple[str, str]) -> str:
    """One instance tagged ``mark`` under its own SSM instance profile, once its agent is Online."""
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
                                               {"Key": mark[0], "Value": mark[1]},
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


def _drop_inline_role(iam, name: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-command"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A rule whose target is a Run Command document sends that document, with the parameters in the
    target's Input, to the instances its tag target selects, and the host runs it.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-rctgt-")
    mark = ("fleet-role", ctx.unique_name("worker-"))
    note = ctx.unique_name("n")

    ssm.create_document(Name=name, Content=json.dumps(_DOC), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    document_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{name}"

    sender = f"{name}-send"
    iam.create_role(RoleName=sender, Tags=[{"Key": "sim2real", "Value": CHECK}],
                    AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                        "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(lambda: _drop_inline_role(iam, sender))
    iam.put_role_policy(RoleName=sender, PolicyName="send-command", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:SendCommand",
            "Resource": [document_arn, f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*"]}]}))
    sender_arn = iam.get_role(RoleName=sender)["Role"]["Arn"]

    events.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException"))
    rule_arn = events.put_rule(Name=name, EventBusName=name, State="ENABLED",
                    EventPattern=json.dumps({"source": ["example.inventory"],
                                             "detail-type": ["restock"]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, EventBusName=name),
                             "ResourceNotFoundException"))
    dlq = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    selector = [{"Key": f"tag:{mark[0]}", "Values": [mark[1]]}]
    added = events.put_targets(Rule=name, EventBusName=name, Targets=[{
        "Id": "run", "Arn": document_arn, "RoleArn": sender_arn,
        "Input": json.dumps({"note": [note]}),
        "RunCommandParameters": {"RunCommandTargets": selector},
        "DeadLetterConfig": {"Arn": dlq_arn},
    }])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=name, EventBusName=name, Ids=["run"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the target: {added['FailedEntries']!r}"

    host = _launch_managed_host(ctx, ec2, iam, ssm, name, mark)

    asked_from = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 300))
    sent = events.put_events(Entries=[{"EventBusName": name, "Source": "example.inventory",
                                       "DetailType": "restock", "Detail": json.dumps({"sku": "a1"})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"

    def commands():
        found = []
        for page in ssm.get_paginator("list_commands").paginate(
                Filters=[{"key": "InvokedAfter", "value": asked_from}]):
            found.extend(c for c in page["Commands"] if c["DocumentName"].endswith(name))
        return found

    # Run Command targets are invoked on a best-effort basis, so the wait spans most of the budget.
    terminal = ("Success", "Failed", "TimedOut", "Cancelled")
    ran = _until(commands, lambda cs: bool(cs) and all(c["Status"] in terminal for c in cs),
                 _left(ctx, 0.6), "a command for the document reaching a terminal status")
    for command in ran:
        assert command["Status"] == "Success", f"a command the rule sent ended {command['Status']!r}"
        assert command["DocumentName"] == document_arn, (
            f"the command named document {command['DocumentName']!r}, expected the target's ARN"
        )
        assert command["Parameters"] == {"note": [note]}, (
            f"the command carried parameters {command['Parameters']!r}, not the target's Input"
        )
        assert command["Targets"] == selector, (
            f"the command targeted {command['Targets']!r}, expected the rule's {selector!r}"
        )
        hosts = [i["InstanceId"] for page in ssm.get_paginator("list_command_invocations").paginate(
            CommandId=command["CommandId"]) for i in page["CommandInvocations"]]
        assert hosts == [host], f"the command reached {len(hosts)!r} instance(s), expected the host"
        printed = ssm.get_command_invocation(CommandId=command["CommandId"], InstanceId=host)
        assert printed["StandardOutputContent"].strip() == f"note={note}", (
            f"the host printed {printed['StandardOutputContent']!r}"
        )
    dead = sqs.receive_message(QueueUrl=dlq, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               MessageAttributeNames=["All"]).get("Messages", [])
    assert dead == [], f"the target dead-lettered {len(dead)!r} event(s): {dead!r}"

    _end_host(ec2, host, _left(ctx, 0.8, 30.0))

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
