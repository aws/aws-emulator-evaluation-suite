"""rule-automation-target-runs-runbook-with-event-parameter."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-automation-target-runs-runbook-with-event-parameter"
GROUP = "event-propagation"
SERVICES = ["events", "ssm"]

_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pauses briefly for the ticket it is started for.",
    "parameters": {"Ticket": {"type": "String", "description": "Ticket the run is for."}},
    "mainSteps": [{"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT2S"}}],
}
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}


_PROPAGATION = {"FAILED_TO_ASSUME_ROLE", "NO_PERMISSIONS"}


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runs_of(ssm, document: str) -> list[dict]:
    """Every automation execution of ``document``."""
    runs: list[dict] = []
    kw = {"Filters": [{"Key": "DocumentNamePrefix", "Values": [document]}]}
    while True:
        page = ssm.describe_automation_executions(**kw)
        runs.extend(
            r for r in page.get("AutomationExecutionMetadataList", []) if r.get("DocumentName") == document
        )
        if not page.get("NextToken"):
            return runs
        kw["NextToken"] = page["NextToken"]


def _remove_runbook(ctx, ssm, document: str) -> None:
    """Delete the runbook once none of its executions is still running."""
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 5.0))
    while any(r.get("AutomationExecutionStatus") not in _TERMINAL for r in _runs_of(ssm, document)):
        if time.monotonic() > deadline:
            raise AssertionError(f"an execution of runbook {document} was still running at cleanup")
        time.sleep(2)
    ssm.delete_document(Name=document)


def _dead_letter_queue(ctx, sqs, rule_arn: str) -> str:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-autotarget-dlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    return url


def _drain_codes(sqs, url: str) -> list[str]:
    """ERROR_CODE of each dead letter on ``url``; each is deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, MessageAttributeNames=["ERROR_CODE"])
    codes = []
    for m in got.get("Messages", []):
        codes.append(m.get("MessageAttributes", {}).get("ERROR_CODE", {}).get("StringValue"))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return codes


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose target is an Automation definition starts the runbook for a matching event,
    passing the parameter its input transformer built from the event, and every run succeeds under
    the target's role.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-targets.html
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sqs = ctx.client("sqs")

    document = ctx.unique_name("sim2real-xsvc-autotarget-")
    ssm.create_document(
        Name=document, DocumentType="Automation", DocumentFormat="JSON", Content=json.dumps(_RUNBOOK),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda d=document: _remove_runbook(ctx, ssm, d), "InvalidDocument"))
    definition = f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-definition/{document}"

    role = ctx.unique_name("sim2real-xsvc-autotarget-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="start-runbook", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
                       "Resource": [
                           f"{definition}:*",
                           f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{document}",
                           f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-execution/*",
                       ]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="start-runbook"), "NoSuchEntity"
    ))

    bus = ctx.unique_name("sim2real-xsvc-autotarget-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda b=bus: events.delete_event_bus(Name=b), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-autotarget-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": ["app.tickets"], "detail-type": ["Ticket Opened"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.delete_rule(Name=r, EventBusName=b), "ResourceNotFoundException"
    ))
    dlq = _dead_letter_queue(ctx, sqs, rule_arn)

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "runbook",
        "Arn": f"{definition}:$DEFAULT",
        "RoleArn": role_arn,
        "DeadLetterConfig": {"Arn": sqs.get_queue_attributes(
            QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]},
        "InputTransformer": {
            "InputPathsMap": {"ticket": "$.detail.ticket"},
            "InputTemplate": '{"Ticket": [<ticket>]}',
        },
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the Automation target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.remove_targets(Rule=r, EventBusName=b, Ids=["runbook"]),
        "ResourceNotFoundException",
    ))

    ticket = ctx.unique_name("TCK-")
    entry = {
        "EventBusName": bus, "Source": "app.tickets", "DetailType": "Ticket Opened",
        "Detail": json.dumps({"ticket": ticket}),
    }
    # A new role and its policy propagate with no condition to poll, and EventBridge does not retry
    # a failed assume or a denied call: the event is re-sent, until the deadline, only on those codes.
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 100.0)
    last_codes: list[str] = []
    resend = True
    runs: list[dict] = []
    while True:
        if resend:
            sent = events.put_events(Entries=[entry])
            assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
            resend = False
        runs = _runs_of(ssm, document)
        if runs and all(r.get("AutomationExecutionStatus") in _TERMINAL for r in runs):
            break
        codes = _drain_codes(sqs, dlq)
        assert all(c in _PROPAGATION for c in codes), (
            f"the Automation target dead-lettered the event with {codes!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(
                f"runbook executions did not all finish before the deadline: "
                f"{[r.get('AutomationExecutionStatus') for r in runs]!r}; "
                f"last dead-letter codes were {last_codes!r}"
            )
        if codes:
            last_codes = codes
            resend = True
        time.sleep(2)

    starter = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/"
    for summary in runs:
        execution = ssm.get_automation_execution(
            AutomationExecutionId=summary["AutomationExecutionId"]
        )["AutomationExecution"]
        assert execution["AutomationExecutionStatus"] == "Success", (
            f"a runbook run ended {execution['AutomationExecutionStatus']!r}, expected 'Success'"
        )
        assert execution.get("Parameters") == {"Ticket": [ticket]}, (
            f"a run's parameters were {execution.get('Parameters')!r}, expected the event's ticket {ticket!r}"
        )
        steps = execution.get("StepExecutions") or []
        assert [s.get("StepName") for s in steps] == ["hold"], (
            f"steps run were {[s.get('StepName') for s in steps]!r}"
        )
        assert steps[0].get("StepStatus") == "Success", f"the hold step ended {steps[0].get('StepStatus')!r}"
        assert execution.get("ExecutedBy", "").startswith(starter), (
            "a runbook run was not started by a session of the target's role"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
