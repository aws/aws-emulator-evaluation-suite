"""rule-automation-target-runs-runbook-with-event-value."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-automation-target-runs-runbook-with-event-value"
GROUP = "automation-target"
SERVICES = ["events", "ssm"]

_SOURCE = "com.example.inventory"
_DETAIL_TYPE = "Restock Requested"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected", "Exited"}


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runbook(param_name: str) -> str:
    """An Automation runbook that writes its Marker input into one named parameter."""
    return json.dumps({
        "schemaVersion": "0.3",
        "assumeRole": "{{AutomationAssumeRole}}",
        "parameters": {
            "AutomationAssumeRole": {"type": "String"},
            "Marker": {"type": "String"},
        },
        "mainSteps": [{
            "name": "storeMarker",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": param_name,
                "Value": "{{Marker}}",
                "Type": "String",
                "Overwrite": True,
            },
        }],
    })


def _executions(ssm, doc: str) -> list:
    """Every automation execution of ``doc``, across pages."""
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [doc]}]}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_executions(**kwargs)
        found += [e for e in page["AutomationExecutionMetadataList"] if e["DocumentName"] == doc]
        token = page.get("NextToken")
        if not token:
            return found


def _await_terminal(ctx, ssm, doc: str) -> None:
    """Wait until no execution of ``doc`` is still running, so its role and runbook can go."""
    deadline = time.monotonic() + max(20.0, min(240.0, _time_left(ctx) - 30.0))
    while True:
        open_runs = [e for e in _executions(ssm, doc)
                     if e["AutomationExecutionStatus"] not in _TERMINAL]
        if not open_runs:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(open_runs)} execution(s) of the runbook never finished")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An event matching a rule whose target is an Automation runbook starts that runbook under a
    role trusting events and ssm, and the runbook receives the event value through the transformer.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-event-bridge.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    ev = ctx.client("events")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-autorole-")
    doc = ctx.unique_name("sim2real-xsvc-restock-")
    param = ctx.unique_name("sim2real-xsvc-marker-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    marker = uuid.uuid4().hex
    region, account = ctx.region, ctx.account
    definition_arn = f"arn:{partition}:ssm:{region}:{account}:automation-definition/{doc}"
    tag = [{"Key": "sim2real", "Value": "xsvc"}]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": ["events.amazonaws.com", "ssm.amazonaws.com"]},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
         "Resource": [f"{definition_arn}:*",
                      f"arn:{partition}:ssm:{region}:{account}:document/{doc}",
                      f"arn:{partition}:ssm:{region}:{account}:automation-execution/*"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn},
        {"Effect": "Allow", "Action": "ssm:PutParameter",
         "Resource": f"arn:{partition}:ssm:{region}:{account}:parameter/{param}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="run-restock", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="run-restock"),
                             "NoSuchEntity"))

    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(param), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))
    ctx.on_cleanup(lambda: _await_terminal(ctx, ssm, doc))

    ev.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    ev.put_rule(Name=rule, EventBusName=bus, Tags=tag, EventPattern=json.dumps(
        {"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}))
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs = ctx.client("sqs")
    dlq = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-dlq-"),
                           tags={"sim2real": "xsvc"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(
        QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule_arn = ev.describe_rule(Name=rule, EventBusName=bus)["Arn"]
    sqs.set_queue_attributes(QueueUrl=dlq, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    template = '{"Marker": [<marker>], "AutomationAssumeRole": ["' + role_arn + '"]}'
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "runbook",
        "Arn": definition_arn,
        "RoleArn": role_arn,
        "DeadLetterConfig": {"Arn": dlq_arn},
        "InputTransformer": {"InputPathsMap": {"marker": "$.detail.marker"},
                             "InputTemplate": template},
    }])
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["runbook"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the Automation target was refused: {put['FailedEntries']!r}"

    # A new role's trust policy takes a few seconds to reach STS, and EventBridge dead-letters a
    # FAILED_TO_ASSUME_ROLE attempt without retrying it; that one code triggers a resend.
    entry = {"EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
             "Detail": json.dumps({"marker": marker})}
    deadline = time.monotonic() + max(60.0, _time_left(ctx) - 90.0)
    sends, resend, value = 0, True, None
    while value is None:
        if resend:
            sent = ev.put_events(Entries=[entry])
            assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"
            sends, resend = sends + 1, False
        try:
            value = ssm.get_parameter(Name=param)["Parameter"]["Value"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        if value is not None:
            break
        for msg in sqs.receive_message(QueueUrl=dlq, MessageAttributeNames=["All"],
                                       MaxNumberOfMessages=10).get("Messages", []):
            sqs.delete_message(QueueUrl=dlq, ReceiptHandle=msg["ReceiptHandle"])
            attrs = msg.get("MessageAttributes", {})
            code = attrs.get("ERROR_CODE", {}).get("StringValue")
            assert code == "FAILED_TO_ASSUME_ROLE", (
                f"EventBridge dead-lettered the runbook start with {code!r}, "
                f"expected only the propagation code FAILED_TO_ASSUME_ROLE")
            resend = True
        if time.monotonic() > deadline:
            raise AssertionError(f"the runbook never wrote its parameter after {sends} send(s)")
        time.sleep(2)

    assert value == marker, f"the runbook wrote {value!r}, expected the event's marker {marker!r}"

    _await_terminal(ctx, ssm, doc)
    runs = _executions(ssm, doc)
    assert runs, "the parameter was written but no execution of the runbook is listed"
    statuses = sorted({e["AutomationExecutionStatus"] for e in runs})
    assert statuses == ["Success"], f"the runbook's executions ended {statuses!r}, expected Success"
    run_id = runs[0]["AutomationExecutionId"]
    assert _UUID.match(run_id), f"the listed execution id is not a UUID ({len(run_id)} chars)"
    detail = ssm.get_automation_execution(AutomationExecutionId=run_id)
    params = detail["AutomationExecution"]["Parameters"]
    assert params.get("Marker") == [marker], (
        f"the execution received Marker {params.get('Marker')!r}, expected [{marker!r}]")
    assert params.get("AutomationAssumeRole") == [role_arn], (
        f"the execution received AutomationAssumeRole {params.get('AutomationAssumeRole')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
