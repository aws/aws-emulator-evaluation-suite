"""automation-definition-target-without-role-arn-rejected-and-with-role-starts-runbook."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-definition-target-without-role-arn-rejected-and-with-role-starts-runbook"
GROUP = "eventing"
SERVICES = ["events", "ssm"]

_SOURCE = "com.example.maintenance"
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected", "Exited"}
_START_WAIT_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bounded(ctx, cap_s: float) -> float:
    """``cap_s`` limited by the time the runner leaves this check, never below a small floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(15.0, min(cap_s, left - 60.0))


def _executions(ssm, doc: str) -> list[dict]:
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}])
    return [e for page in pages for e in page["AutomationExecutionMetadataList"]
            if e["DocumentName"] == doc]


def _settle_executions(ssm, doc: str, budget_s: float) -> None:
    """Cancel every still-running execution of ``doc`` and wait until all are terminal."""
    for e in _executions(ssm, doc):
        if e["AutomationExecutionStatus"] not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=e["AutomationExecutionId"],
                                          Type="Cancel")
    deadline = time.monotonic() + budget_s
    while True:
        running = [e["AutomationExecutionStatus"] for e in _executions(ssm, doc)
                   if e["AutomationExecutionStatus"] not in _TERMINAL]
        if not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"executions still {running!r} after {budget_s}s")
        time.sleep(2)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule target naming a Systems Manager automation definition is refused without a RoleArn;
    with a role EventBridge can assume, the same target is stored and a matching event starts it.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    rule = ctx.unique_name("sim2real-xsvc-autotgt-")
    doc = ctx.unique_name("sim2real-xsvc-autotgt-")
    role = ctx.unique_name("sim2real-xsvc-autotgt-")
    detail_type = ctx.unique_name("maintenance-requested-")

    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        Content=json.dumps({
            "schemaVersion": "0.3",
            "description": "Pauses for one second and ends.",
            "mainSteps": [{"name": "pause", "action": "aws:sleep",
                           "inputs": {"Duration": "PT1S"}}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    partition = iam.meta.partition
    definition_arn = (f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:"
                      f"automation-definition/{doc}:$DEFAULT")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    # Executions run under the role, so they reach a terminal state before it is deleted.
    ctx.on_cleanup(lambda: _settle_executions(ssm, doc, 120))
    iam.put_role_policy(RoleName=role, PolicyName="start-runbook", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "ssm:StartAutomationExecution",
            "Resource": [
                f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:automation-definition/{doc}:*",
                f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:document/{doc}",
                f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:automation-execution/*",
            ],
        }],
    }))

    dlq_url = sqs.create_queue(QueueName=rule, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    rule_arn = events.put_rule(
        Name=rule, State="ENABLED",
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [detail_type]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": dlq_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["runbook"]),
                             "ResourceNotFoundException"))

    code, message = _refusal(lambda: events.put_targets(
        Rule=rule, Targets=[{"Id": "runbook", "Arn": definition_arn}]))
    assert code == "ValidationException", (
        f"a role-less automation-definition target was refused with {code!r}"
    )
    # The message quotes the target ARN the request named, ending in its $DEFAULT qualifier.
    assert message.startswith("RoleArn is required for target ") and message.endswith(
        ":$DEFAULT."), (
        f"the refusal of a role-less automation-definition target does not say a RoleArn is "
        f"required: {message!r}"
    )
    listed = events.list_targets_by_rule(Rule=rule)["Targets"]
    assert listed == [], f"the refused target was stored anyway: {len(listed)} target(s) listed"

    put = events.put_targets(
        Rule=rule, Targets=[{"Id": "runbook", "Arn": definition_arn, "RoleArn": role_arn,
                             "DeadLetterConfig": {"Arn": dlq_arn},
                             "RetryPolicy": {"MaximumRetryAttempts": 2}}])
    assert put["FailedEntryCount"] == 0, f"the target with a role was refused: {put!r}"
    listed = events.list_targets_by_rule(Rule=rule)["Targets"]
    assert [(t["Id"], t["Arn"], t.get("RoleArn")) for t in listed] == [
        ("runbook", definition_arn, role_arn)
    ], f"stored targets were {[(t['Id'], t.get('RoleArn') == role_arn) for t in listed]!r}"

    assert _executions(ssm, doc) == [], "the runbook ran before any matching event was sent"
    # fixed-wait: IAM exposes no signal that a new role is assumable; the send loop below retries.
    time.sleep(10)
    # A freshly created role becomes assumable after a short propagation; a later event is
    # sent only while no execution has started yet, at most a few times.
    deadline = time.monotonic() + _bounded(ctx, _START_WAIT_S)
    sends = 0
    started: list[dict] = []
    next_send = time.monotonic()
    while not started:
        if time.monotonic() >= next_send and sends < 5:
            sent = events.put_events(Entries=[{
                "Source": _SOURCE, "DetailType": detail_type, "Detail": json.dumps({"window": "now"}),
            }])
            assert sent["FailedEntryCount"] == 0, f"the matching event was refused: {sent!r}"
            sends += 1
            next_send = time.monotonic() + 45
        started = _executions(ssm, doc)
        if not started:
            if time.monotonic() >= deadline:
                dead = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10,
                                           MessageAttributeNames=["All"]).get("Messages", [])
                reasons = [{k: v.get("StringValue") for k, v in m.get("MessageAttributes", {})
                            .items() if k.startswith("ERROR")} for m in dead]
                raise AssertionError(
                    f"no execution of the target runbook started after {sends} matching "
                    f"event(s); undelivered invocations: {reasons!r}")
            time.sleep(2)

    execution_id = started[0]["AutomationExecutionId"]
    while True:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"]
        if status in _TERMINAL:
            break
        assert time.monotonic() < deadline, f"the started execution is still {status!r}"
        time.sleep(2)
    assert status == "Success", f"the runbook the rule started ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
