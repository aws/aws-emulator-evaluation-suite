"""caller-event-with-states-source-rejected-while-execution-events-arrive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "caller-event-with-states-source-rejected-while-execution-events-arrive"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

_EXECUTION_WAIT_S = 120.0
_EVENTS_WAIT_S = 180.0
# DeleteStateMachine returns at once; the machine stays describable as DELETING for minutes.
_DELETE_WAIT_S = 600.0
_DETAIL_TYPE = "Step Functions Execution Status Change"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_DEFINITION = {"StartAt": "Done", "States": {"Done": {"Type": "Pass", "Result": {"ok": True}, "End": True}}}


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


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying only while Step Functions cannot yet assume the role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {_DELETE_WAIT_S}s after its delete")
        time.sleep(10)


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Execution status events reach a rule with source aws.states, while a caller's own event
    claiming that source is refused per entry and never delivered; a caller source still is.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    sqs = ctx.client("sqs")
    ev = ctx.client("events")

    role = ctx.unique_name("sim2real-xsvc-statesrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    sm_arn = _create_machine(sfn, ctx.unique_name("sim2real-xsvc-states-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, sm_arn), "StateMachineDoesNotExist"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-states-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    own_source = "sim2real.states-twin"
    rule = ctx.unique_name("sim2real-xsvc-statesrule-")
    rule_arn = ev.put_rule(
        Name=rule, State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
        EventPattern=json.dumps({"source": ["aws.states", own_source],
                                 "detail": {"stateMachineArn": [sm_arn]}}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = ev.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    marker = ctx.unique_name("forged-")
    forged_detail = json.dumps({"stateMachineArn": sm_arn, "status": "SUCCEEDED", "marker": marker})
    sent = ev.put_events(Entries=[
        {"Source": "aws.states", "DetailType": _DETAIL_TYPE, "Detail": forged_detail},
        {"Source": own_source, "DetailType": _DETAIL_TYPE, "Detail": forged_detail},
    ])
    forged, twin = sent["Entries"]
    assert sent["FailedEntryCount"] == 1, f"expected one refused entry, got {sent['Entries']!r}"
    got = (forged.get("ErrorCode"), forged.get("ErrorMessage"), "EventId" in forged)
    want = ("NotAuthorizedForSourceException", "Not authorized for the source.", False)
    assert got == want, f"the aws.states entry was answered {got!r}, expected {want!r}"
    assert "EventId" in twin and "ErrorCode" not in twin, f"the caller-source twin was refused: {twin!r}"

    bodies: list = []

    def _drain() -> None:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", []):
            bodies.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])

    # A new rule can take seconds to start matching: the twin arriving shows it is live before
    # the execution emits events it must catch. Re-sending the accepted twin stays bounded.
    twin_ids = {twin["EventId"]}
    for _ in range(6):
        deadline = time.monotonic() + 20
        while not any(b["id"] in twin_ids for b in bodies) and time.monotonic() < deadline:
            _drain()
        if any(b["id"] in twin_ids for b in bodies):
            break
        again = ev.put_events(Entries=[{"Source": own_source, "DetailType": _DETAIL_TYPE, "Detail": forged_detail}])
        assert again["FailedEntryCount"] == 0, f"the caller-source twin was refused: {again['Entries']!r}"
        twin_ids.add(again["Entries"][0]["EventId"])
    assert any(b["id"] in twin_ids for b in bodies), "the caller-source twin never reached the queue"

    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("run-"))["executionArn"]
    deadline = time.monotonic() + _EXECUTION_WAIT_S
    status = "RUNNING"
    while status == "RUNNING" and time.monotonic() < deadline:
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
        if status == "RUNNING":
            time.sleep(2)
    assert status == "SUCCEEDED", f"the Pass-only execution ended {status!r}, expected 'SUCCEEDED'"

    def _statuses() -> set:
        return {b["detail"].get("status") for b in bodies if b["source"] == "aws.states"}

    deadline = time.monotonic() + _EVENTS_WAIT_S
    while not {"RUNNING", "SUCCEEDED"} <= _statuses() and time.monotonic() < deadline:
        _drain()
    seen = sorted((b["source"], b["detail"].get("status")) for b in bodies)
    assert {"RUNNING", "SUCCEEDED"} <= _statuses(), (
        f"within {_EVENTS_WAIT_S}s the queue saw (source, status) {seen!r}"
    )

    genuine = [b for b in bodies if b["source"] == "aws.states"]
    assert all(b["detail"].get("executionArn") == exec_arn and "marker" not in b["detail"] for b in genuine), (
        f"an aws.states event did not come from the execution: {[b['detail'] for b in genuine]!r}"
    )
    shape = {(b["detail-type"], b["account"], b["region"], tuple(b["resources"])) for b in genuine}
    assert shape == {(_DETAIL_TYPE, ctx.account, ctx.region, (exec_arn,))}, (
        f"execution events carried (detail-type, account, region, resources) {shape!r}"
    )
    twins = [b for b in bodies if b["source"] == own_source]
    assert twins and all(b["detail"].get("marker") == marker for b in twins), (
        f"the caller-source twin arrived as {twins!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
