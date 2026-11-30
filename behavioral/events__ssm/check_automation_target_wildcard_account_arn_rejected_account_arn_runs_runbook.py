"""automation-target-wildcard-account-arn-rejected-account-arn-runs-runbook."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-target-wildcard-account-arn-rejected-account-arn-runs-runbook"
GROUP = "automation-target"
SERVICES = ["events", "ssm"]

_TAG = [{"Key": "sim2real", "Value": "rule-target-automation-definition"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on the not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runbook(marker_description: str) -> str:
    """An Automation runbook with one required string parameter and a one-second sleep step."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": marker_description,
        "parameters": {"Marker": {"type": "String", "description": "Value copied from the event."}},
        "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    })


def _executions(ssm, doc: str) -> list:
    """Every Automation execution of runbook ``doc``, across pages."""
    found, token = [], None
    while True:
        kw = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [doc]}]}
        if token:
            kw["NextToken"] = token
        page = ssm.describe_automation_executions(**kw)
        found.extend(
            e for e in page["AutomationExecutionMetadataList"] if e["DocumentName"] == doc
        )
        token = page.get("NextToken")
        if not token:
            return found


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _dead_letters(sqs, url: str) -> list:
    """Messages taken off the target's dead-letter queue, as their attributes."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
    ).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [
        {k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()} for m in got
    ]


_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected", "Exited"}


def _run_once(ctx, events, ssm, sqs, dlq: str, bus: str, doc: str, marker: str) -> dict:
    """Send the matching event until the runbook reaches a terminal status.

    A new role's credentials can be refused at first use; such an invocation is dead-lettered at
    once (no EventBridge retries), and the event is sent again, a bounded number of times.
    """
    failures: list = []
    for attempt in range(8):
        sent = events.put_events(Entries=[{
            "EventBusName": bus, "Source": "com.example.orders", "DetailType": "OrderShipped",
            "Detail": json.dumps({"marker": marker}),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent!r}"
        left = ctx.time_left()
        deadline = time.monotonic() + max(20.0, (left if left is not None else 240.0) - 60.0)
        while True:
            done = [e for e in _executions(ssm, doc) if e["AutomationExecutionStatus"] in _TERMINAL]
            if done:
                return done[0]
            failed = _dead_letters(sqs, dlq)
            if failed:
                break
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no execution of the runbook reached a terminal status and nothing was "
                    f"dead-lettered; earlier dead letters: {failures!r}"
                )
            time.sleep(1)
        propagating = {"NO_PERMISSIONS", "FAILED_TO_ASSUME_ROLE"}
        assert all(f.get("ERROR_CODE") in propagating for f in failed), (
            f"the runbook target's invocation was dead-lettered: {failed!r}"
        )
        failures.extend(failed)
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError(f"every invocation of the runbook target was dead-lettered: {failures!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """PutTargets refuses a runbook target whose automation-definition ARN has * for the account;
    the same ARN with the account id is accepted and runs the runbook with the event's value.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-event-bridge.html
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    doc = ctx.unique_name("sim2real-xsvc-rb-")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    role = ctx.unique_name("sim2real-xsvc-role-")
    queue = ctx.unique_name("sim2real-xsvc-dlq-")
    marker = uuid.uuid4().hex

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    definition = f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-definition/{doc}"
    iam.put_role_policy(
        RoleName=role, PolicyName="start-runbook",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
                           "Resource": [
                               definition, f"{definition}:*",
                               f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}",
                               f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-execution/*",
                           ]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="start-runbook"), "NoSuchEntity"
    ))

    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON",
        Content=_runbook("Pauses one second."), Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    events.create_event_bus(Name=bus, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    events.put_rule(
        Name=rule, EventBusName=bus, Tags=_TAG,
        EventPattern=json.dumps({"source": ["com.example.orders"], "detail-type": ["OrderShipped"]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
    ))

    rule_arn = events.describe_rule(Name=rule, EventBusName=bus)["Arn"]
    dlq_url = sqs.create_queue(QueueName=queue, tags={"sim2real": "rule-target-automation-definition"})[
        "QueueUrl"
    ]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=dlq_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})

    def _target(arn: str) -> dict:
        return {
            "Id": "runbook", "Arn": arn, "RoleArn": role_arn,
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
            "InputTransformer": {"InputPathsMap": {"m": "$.detail.marker"},
                                 "InputTemplate": '{"Marker": [<m>]}'},
        }

    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["runbook"]),
        "ResourceNotFoundException",
    ))
    wildcard = f"arn:aws:ssm:{ctx.region}:*:automation-definition/{doc}"
    code, message = _error(
        lambda: events.put_targets(Rule=rule, EventBusName=bus, Targets=[_target(wildcard)])
    )
    # The message quotes the refused ARN; it is graded with that ARN replaced by a placeholder.
    got = (code, message.replace(wildcard, "<arn>"))
    assert got == (
        "ValidationException",
        "Parameter <arn> is not valid. Reason: Provided Arn is not in correct format.",
    ), f"a wildcard-account runbook ARN was answered {got!r}"
    after = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert after == [], f"the refused target was attached anyway: {after!r}"

    target_arn = definition
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[_target(target_arn)])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the runbook target: {put!r}"

    listed = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [t["Arn"] for t in listed] == [target_arn], (
        f"the rule lists targets {[t['Arn'] for t in listed]!r}, expected only {target_arn!r}"
    )

    assert _executions(ssm, doc) == [], "the runbook ran before any event was sent"

    first = _run_once(ctx, events, ssm, sqs, dlq_url, bus, doc, marker)
    execution = ssm.get_automation_execution(
        AutomationExecutionId=first["AutomationExecutionId"]
    )["AutomationExecution"]
    assert execution["AutomationExecutionStatus"] == "Success", (
        f"the runbook execution ended {execution['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    assert execution["DocumentName"] == doc, (
        f"the execution ran document {execution['DocumentName']!r}, expected the rule's runbook"
    )
    assert execution["Parameters"] == {"Marker": [marker]}, (
        f"the execution received parameters {execution['Parameters']!r}, "
        f"expected Marker set to the event's value {marker!r}"
    )
    steps = [(s["StepName"], s["StepStatus"]) for s in execution["StepExecutions"]]
    assert steps == [("pause", "Success")], f"the runbook's steps ran as {steps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
