"""automation-target-missing-required-parameter-accepted-never-runs."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-target-missing-required-parameter-accepted-never-runs"
GROUP = "automation-target"
SERVICES = ["events", "ssm"]

_LABEL = "automation-target-missing-parameter"
_TAGS = [{"Key": "sim2real", "Value": _LABEL}]
# Codes EventBridge records while a role it was just handed is not yet usable.
_ROLE_NOT_READY = {"NO_PERMISSIONS", "FAILED_TO_ASSUME_ROLE"}
_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected", "Exited"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises unless AWS says it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _content() -> str:
    """A runbook whose Ticket parameter has no default and so must be supplied; Queue is optional."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Records a ticket value and waits one second.",
        "parameters": {
            "Ticket": {"type": "String", "description": "Ticket to record."},
            "Queue": {"type": "String", "default": "general", "description": "Queue to file under."},
        },
        "mainSteps": [{"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })


def _runs(ssm, doc: str) -> list:
    """Automation executions of runbook ``doc``, every page."""
    out, token = [], None
    while True:
        kw = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [doc]}]}
        if token:
            kw["NextToken"] = token
        page = ssm.describe_automation_executions(**kw)
        out += [e for e in page["AutomationExecutionMetadataList"] if e["DocumentName"] == doc]
        token = page.get("NextToken")
        if not token:
            return out


def _drain(sqs, url: str) -> list:
    """Dead letters removed from the queue, each as its message attributes."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [{k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()}
            for m in msgs]


def _ssm_error(text: str) -> tuple:
    """``(code, message)`` of the Systems Manager error a dead letter's ERROR_MESSAGE quotes."""
    head, _, detail = text.partition(" (Service: ")
    fields = dict(
        part.strip().split(": ", 1) for part in detail.rstrip(")").split(";") if ": " in part
    )
    return fields.get("Error Code"), head


def _left(ctx, reserve: float, floor: float) -> float:
    """Seconds a wait may take: what the runner leaves, less ``reserve``, never under ``floor``."""
    left = ctx.time_left()
    return max(floor, (left if left is not None else 240.0) - reserve)


@tags("axis:negative-delivery", "cap:c3", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A runbook target given no value for a required parameter is accepted by PutTargets, but a
    matching event never starts it: the invocation fails into the target's dead-letter queue.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-event-bridge.html
    """
    events, ssm = ctx.client("events"), ctx.client("ssm")
    iam, sqs = ctx.client("iam"), ctx.client("sqs")

    role = ctx.unique_name("sim2real-xsvc-ebrole-")
    bus = ctx.unique_name("sim2real-xsvc-ebbus-")
    rule = ctx.unique_name("sim2real-xsvc-ebrule-")
    queue = ctx.unique_name("sim2real-xsvc-ebdlq-")
    given = ctx.unique_name("sim2real-xsvc-given-")
    omitted = ctx.unique_name("sim2real-xsvc-omitted-")
    ticket = str(uuid.uuid4())

    role_arn = iam.create_role(
        RoleName=role, Tags=_TAGS,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "events.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    prefix = f"arn:aws:ssm:{ctx.region}:{ctx.account}"
    resources = [f"{prefix}:automation-execution/*"]
    for name in (given, omitted):
        resources += [f"{prefix}:automation-definition/{name}:*", f"{prefix}:document/{name}"]
    iam.put_role_policy(RoleName=role, PolicyName="runbooks", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
                       "Resource": resources}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="runbooks"), "NoSuchEntity"
    ))

    for name in (given, omitted):
        ssm.create_document(Name=name, DocumentType="Automation", DocumentFormat="JSON",
                            Content=_content(), Tags=_TAGS)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))

    events.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, Tags=_TAGS,
        EventPattern=json.dumps({"source": ["com.example.helpdesk"], "detail-type": ["TicketOpened"]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
    ))

    dlq = sqs.create_queue(QueueName=queue, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Principal": {"Service": "events.amazonaws.com"},
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})

    given_arn = f"{prefix}:automation-definition/{given}"
    omitted_arn = f"{prefix}:automation-definition/{omitted}"
    shared = {"RoleArn": role_arn, "DeadLetterConfig": {"Arn": dlq_arn},
              "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}}
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["given", "omitted"]),
        "ResourceNotFoundException",
    ))
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "given", "Arn": given_arn, **shared,
         "InputTransformer": {"InputPathsMap": {"t": "$.detail.ticket"},
                              "InputTemplate": '{"Ticket": [<t>]}'}},
        {"Id": "omitted", "Arn": omitted_arn, "Input": '{"Queue": ["priority"]}', **shared},
    ])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused a runbook target: {put!r}"
    attached = sorted(
        (t["Id"], t["Arn"]) for t in events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    )
    assert attached == [("given", given_arn), ("omitted", omitted_arn)], (
        f"the rule lists targets {attached!r}, expected both runbook targets"
    )

    # Resend while the role is not yet usable; each such attempt is dead-lettered at once.
    letters: list = []
    done: list = []
    for attempt in range(8):
        sent = events.put_events(Entries=[{
            "EventBusName": bus, "Source": "com.example.helpdesk", "DetailType": "TicketOpened",
            "Detail": json.dumps({"ticket": ticket}),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent!r}"
        deadline = time.monotonic() + _left(ctx, 90.0, 20.0)
        retry = False
        while not done:
            done = [e for e in _runs(ssm, given) if e["AutomationExecutionStatus"] in _DONE]
            got = _drain(sqs, dlq)
            letters += got
            if any(g.get("TARGET_ARN") == given_arn for g in got):
                stray = [g for g in got if g.get("ERROR_CODE") not in _ROLE_NOT_READY]
                assert stray == [], f"a dead letter carried an unexpected error: {stray!r}"
                retry = True
                break
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the control runbook never finished and nothing was dead-lettered for it; "
                    f"dead letters so far: {letters!r}"
                )
            if not done:
                time.sleep(1)
        if done:
            break
        if retry:
            time.sleep(min(2 ** attempt, 16))
    assert done, f"every invocation of the control runbook was dead-lettered: {letters!r}"

    control = ssm.get_automation_execution(
        AutomationExecutionId=done[0]["AutomationExecutionId"])["AutomationExecution"]
    assert (control["AutomationExecutionStatus"], control["Parameters"]) == (
        "Success", {"Ticket": [ticket]}
    ), (
        f"the control runbook ended {control['AutomationExecutionStatus']!r} with parameters "
        f"{control['Parameters']!r}, expected Success with Ticket {ticket!r}"
    )

    # The invocation for the omitted parameter fails at once; wait for its dead letter.
    deadline = time.monotonic() + _left(ctx, 60.0, 20.0)
    while True:
        refused = [g for g in letters if g.get("TARGET_ARN") == omitted_arn
                   and g.get("ERROR_CODE") not in _ROLE_NOT_READY]
        if refused:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no dead letter recorded why the runbook without its parameter did not run; "
                f"dead letters: {letters!r}"
            )
        letters += _drain(sqs, dlq)
        time.sleep(1)
    got = {(g["RULE_ARN"], g["ERROR_CODE"]) + _ssm_error(g["ERROR_MESSAGE"]) for g in refused}
    assert got == {(
        rule_arn, "INVALID_PARAMETER", "InvalidAutomationExecutionParametersException",
        "Missing required parameter: Ticket in user inputs.",
    )}, f"the dead letter for the omitted parameter read {refused!r}"
    assert _runs(ssm, omitted) == [], "the runbook given no Ticket value was started"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
