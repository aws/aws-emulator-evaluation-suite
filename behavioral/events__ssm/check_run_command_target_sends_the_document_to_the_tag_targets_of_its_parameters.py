"""run-command-target-sends-the-document-to-the-tag-targets-of-its-parameters."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-target-sends-the-document-to-the-tag-targets-of-its-parameters"
GROUP = "run-command-target"
SERVICES = ["events", "ssm"]

_SOURCE = "custom.fleetops"
_COMMAND_DOC = {
    "schemaVersion": "2.2",
    "description": "Prints the marker it is given.",
    "parameters": {"marker": {"type": "String", "allowedPattern": "^[a-z0-9-]{1,64}$"}},
    "mainSteps": [{"action": "aws:runShellScript", "name": "printMarker",
                   "inputs": {"runCommand": ["echo {{ marker }}"]}}],
}


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _commands_for(ssm, doc: str, since: str) -> list:
    """Every command invoked after ``since`` with document ``doc``, named by name or by ARN."""
    out = []
    for page in ssm.get_paginator("list_commands").paginate(
            Filters=[{"key": "InvokedAfter", "value": since}]):
        out.extend(c for c in page["Commands"]
                   if c["DocumentName"] == doc or c["DocumentName"].endswith(f":document/{doc}"))
    return out


@tags("axis:happy-path", "cap:c1", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose target is an SSM document sends that document through Run Command to the
    tag targets in RunCommandParameters, with the target Input as the document parameters.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")

    doc = ctx.unique_name("sim2real-xsvc-cmd-")
    ssm.create_document(Name=doc, Content=json.dumps(_COMMAND_DOC), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    doc_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}"
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 240))
    while ssm.describe_document(Name=doc)["Document"]["Status"] != "Active":
        if time.monotonic() > deadline:
            raise AssertionError("the command document never became Active")
        time.sleep(2)

    role = ctx.unique_name("sim2real-xsvc-ebrc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ssm:SendCommand",
        "Resource": [doc_arn, f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*",
                     f"arn:aws:ssm:{ctx.region}:{ctx.account}:managed-instance/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="send-command", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-command"),
                             "NoSuchEntity"))

    dlq = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-rcdlq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-rcr-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps({"source": [_SOURCE], "detail-type": ["patch-wave"]}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    dlq_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": dlq_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=dlq, Attributes={"Policy": json.dumps(dlq_policy)})
    # A tag key and value no instance carries: the command reaches no host.
    tag_key, tag_value = ctx.unique_name("wave"), ctx.unique_name("ring")
    marker = ctx.unique_name("mark").lower()
    out = events.put_targets(Rule=rule, Targets=[{
        "Id": "runcmd", "Arn": doc_arn, "RoleArn": role_arn,
        "Input": json.dumps({"marker": [marker]}),
        "RunCommandParameters": {"RunCommandTargets": [{"Key": f"tag:{tag_key}", "Values": [tag_value]}]},
        "DeadLetterConfig": {"Arn": dlq_arn},
    }])
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the Run Command target: {out['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["runcmd"]),
                             "ResourceNotFoundException"))
    listed = events.list_targets_by_rule(Rule=rule)["Targets"]
    assert [t["RunCommandParameters"] for t in listed] == [
        {"RunCommandTargets": [{"Key": f"tag:{tag_key}", "Values": [tag_value]}]}], (
        f"the rule stores RunCommandParameters {[t.get('RunCommandParameters') for t in listed]!r}")

    # A rule takes effect a little after PutRule, and a fresh role after IAM propagates:
    # resend the trigger until one command is sent, at most a dozen times.
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    sends = 0
    deadline = time.monotonic() + max(60.0, min(400.0, _time_left(ctx) - 90))
    commands: list = []
    while not commands:
        if sends < 12:
            res = events.put_events(Entries=[{"Source": _SOURCE, "DetailType": "patch-wave",
                                              "Detail": json.dumps({"wave": 1})}])
            assert res["FailedEntryCount"] == 0, f"PutEvents refused the trigger: {res!r}"
            sends += 1
        for _ in range(5):
            commands = _commands_for(ssm, doc, since)
            if commands:
                break
            time.sleep(2)
        if not commands and time.monotonic() > deadline:
            dead = sqs.receive_message(QueueUrl=dlq, MaxNumberOfMessages=1, MessageAttributeNames=["All"])
            why = [{k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()
                    if k in ("ERROR_CODE", "ERROR_MESSAGE")} for m in dead.get("Messages", [])]
            raise AssertionError(f"no command was sent with the target document after {sends} "
                                 f"trigger(s); dead-lettered invocations: {why!r}")

    for cmd in commands:
        assert cmd["DocumentName"] == doc_arn, (
            f"the command names its document as {'the name' if cmd['DocumentName'] == doc else 'another value'}, "
            "not the target ARN")
        assert cmd["Targets"] == [{"Key": f"tag:{tag_key}", "Values": [tag_value]}], (
            f"the command was sent to targets {cmd['Targets']!r}")
        assert cmd["InstanceIds"] == [], f"the command named {len(cmd['InstanceIds'])} instance id(s)"
        assert cmd["Parameters"] == {"marker": [marker]}, (
            f"the command carried parameters {cmd['Parameters']!r}, not the target Input")

    first = commands[0]["CommandId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", first), (
        f"the command id is not a UUID ({len(first)} characters)")
    while True:
        cmd = ssm.list_commands(CommandId=first)["Commands"][0]
        if cmd["Status"] not in ("Pending", "InProgress", "Cancelling"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the command is still {cmd['Status']!r}")
        time.sleep(2)
    assert (cmd["Status"], cmd["TargetCount"]) == ("Success", 0), (
        f"a command whose tag matches no instance ended {cmd['Status']!r} with "
        f"{cmd['TargetCount']} target(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
