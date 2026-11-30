"""rule-target-starts-automation-under-the-assume-role-named-in-its-input."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-target-starts-automation-under-the-assume-role-named-in-its-input"
GROUP = "automation-targets"
SERVICES = ["events", "ssm"]

_SOURCE = "app.inventory"
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected"}

_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Reports the identity the automation runs as.",
    "assumeRole": "{{ AutomationAssumeRole }}",
    "parameters": {
        "AutomationAssumeRole": {"type": "String"},
        "Marker": {"type": "String"},
    },
    "mainSteps": [{
        "name": "whoami",
        "action": "aws:executeAwsApi",
        "inputs": {"Service": "sts", "Api": "GetCallerIdentity"},
        "outputs": [{"Name": "CallerArn", "Selector": "$.Arn", "Type": "String"}],
    }],
    "outputs": ["whoami.CallerArn"],
}


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, name: str, service: str, policy: dict | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="start", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="start"),
                                 "NoSuchEntity"))
    return arn


def _executions(ssm, document: str) -> list[dict]:
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}])
    return [e for p in pages for e in p["AutomationExecutionMetadataList"]
            if e["DocumentName"] == document]


def _settle(ssm, document: str, budget_s: float = 120.0) -> None:
    """Wait until every execution of the runbook is terminal, so its document can go."""
    deadline = time.monotonic() + budget_s
    while any(e["AutomationExecutionStatus"] not in _TERMINAL for e in _executions(ssm, document)):
        if time.monotonic() > deadline:
            raise AssertionError(f"executions of {document} still running after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule whose target is an Automation runbook starts it with the target input as parameters:
    the AutomationAssumeRole named there is the identity the runbook's step runs as.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-event-bridge.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    document = ctx.unique_name("sim2real-xsvc-whoami-")
    automation_role = ctx.unique_name("sim2real-xsvc-auto-")
    definition_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:automation-definition/{document}"
    automation_arn = _role(ctx, iam, automation_role, "ssm.amazonaws.com", None)
    invoke_arn = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-start-"), "events.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
             "Resource": [definition_arn, f"{definition_arn}:*",
                          f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:document/{document}",
                          f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:automation-execution/*"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": automation_arn,
             "Condition": {"StringEquals": {"iam:PassedToService": "ssm.amazonaws.com"}}},
        ],
    })

    ssm.create_document(Name=document, Content=json.dumps(_RUNBOOK), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    ctx.on_cleanup(lambda: _settle(ssm, document))

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-autodlq-"),
                               tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-auto-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                    EventPattern=json.dumps({"source": [_SOURCE], "detail-type": ["Reconcile"]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    template = '{"Marker": [<marker>], "AutomationAssumeRole": ["%s"]}' % automation_arn
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "runbook", "Arn": definition_arn, "RoleArn": invoke_arn,
        "InputTransformer": {"InputPathsMap": {"marker": "$.detail.marker"},
                             "InputTemplate": template},
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
        "DeadLetterConfig": {"Arn": dlq_arn},
    }])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["runbook"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"put_targets failed: {put['FailedEntries']!r}"

    # New roles and a new rule take a while to become usable; a dropped or failed start is
    # retried with a fresh event, at most four times, and only a successful run is graded.
    finished = None
    runs: dict[str, dict] = {}
    for attempt in range(4):
        marker = f"{document}-{attempt}"
        sent = events.put_events(Entries=[{"Source": _SOURCE, "DetailType": "Reconcile",
                                           "EventBusName": bus,
                                           "Detail": json.dumps({"marker": marker})}])
        assert sent["FailedEntryCount"] == 0, f"put_events failed: {sent['Entries']!r}"
        until = time.monotonic() + max(20.0, min(45.0, _time_left(ctx) - 150))
        while finished is None and time.monotonic() < until:
            for meta in _executions(ssm, document):
                run_id = meta["AutomationExecutionId"]
                if run_id not in runs and meta["AutomationExecutionStatus"] in _TERMINAL:
                    runs[run_id] = ssm.get_automation_execution(
                        AutomationExecutionId=run_id)["AutomationExecution"]
            done = [r for r in runs.values() if r["AutomationExecutionStatus"] == "Success"]
            if done:
                finished = done[0]
            else:
                time.sleep(2)
        if finished is not None:
            break
    failed = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                 MessageAttributeNames=["All"]).get("Messages", [])
    assert finished is not None, (
        "no automation execution succeeded for any of four events; failed deliveries: "
        f"{[{k: v.get('StringValue') for k, v in m.get('MessageAttributes', {}).items()} for m in failed]!r}; "
        "executions seen: "
        f"{[(r['AutomationExecutionStatus'], r['Parameters'], r.get('FailureMessage')) for r in runs.values()]!r}"
    )

    params = finished["Parameters"]
    assert params.get("AutomationAssumeRole") == [automation_arn], (
        f"AutomationAssumeRole parameter was {params.get('AutomationAssumeRole')!r}, "
        "expected the role named in the target input"
    )
    sent_markers = [[f"{document}-{i}"] for i in range(attempt + 1)]
    assert params.get("Marker") in sent_markers, (
        f"Marker parameter was {params.get('Marker')!r}, not a value carried by a sent event"
    )
    assert set(params) == {"AutomationAssumeRole", "Marker"}, (
        f"execution parameters were {sorted(params)!r}, expected exactly the two from the input"
    )
    caller = finished["Outputs"].get("whoami.CallerArn", [])
    expected_prefix = f"arn:{partition}:sts::{ctx.account}:assumed-role/{automation_role}/"
    assert len(caller) == 1 and caller[0].startswith(expected_prefix), (
        f"the runbook step ran as {caller!r}, not as a session of the automation role"
    )
    assert finished["DocumentVersion"] == "1", (
        f"the target ran document version {finished['DocumentVersion']!r}, expected '1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
