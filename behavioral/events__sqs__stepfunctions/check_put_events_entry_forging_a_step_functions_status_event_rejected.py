"""put-events-entry-forging-a-step-functions-status-event-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-entry-forging-a-step-functions-status-event-rejected"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

_STATUS_DETAIL_TYPE = "Step Functions Execution Status Change"
_LABEL = {"Key": "sim2real", "Value": "sfn-forged-status"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _stop_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _pass_machine(ctx, iam, sfn) -> str:
    """A one-Pass-state machine: it calls no service, so its role carries no permissions."""
    role = ctx.unique_name("sim2real-xsvc-sfnpass-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    definition = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-xsvc-forge-")[:80]
    # CreateStateMachine refuses a role IAM has not propagated yet; retry only that refusal.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": _LABEL["Key"], "value": _LABEL["Value"]}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A customer PutEvents entry with the aws.states source is refused per entry and never reaches
    the rule that a real execution's status event, and the same entry under a custom source, reach.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-forge-")[:80],
                           tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sm_arn = _pass_machine(ctx, iam, sfn)

    # Keyed on the machine ARN only: genuine, forged and custom-source events all match it.
    rule = ctx.unique_name("sim2real-xsvc-forge-")[:64]
    rule_arn = events.put_rule(Name=rule, Tags=[_LABEL], EventPattern=json.dumps(
        {"detail": {"stateMachineArn": [sm_arn]}}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "sink", "Arn": q_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["sink"]),
                             "ResourceNotFoundException"))

    def forged(source: str, marker: str) -> dict:
        return {"Source": source, "DetailType": _STATUS_DETAIL_TYPE, "Detail": json.dumps({
            "stateMachineArn": sm_arn, "status": "FAILED", "marker": marker})}

    # The legal neighbour: the same entry under a custom source is accepted and delivered,
    # re-sent until the new rule is live.
    received: list[dict] = []
    for attempt in range(8):
        ok = events.put_events(Entries=[forged("sim2real.states", f"custom-{attempt}")])
        assert ok["FailedEntryCount"] == 0, f"the custom-source entry failed: {ok['Entries']!r}"
        until = time.monotonic() + 15
        while time.monotonic() < until and not any(
                e["source"] == "sim2real.states" for e in received):
            received.extend(_take(sqs, url))
        if any(e["source"] == "sim2real.states" for e in received):
            break
        assert attempt < 7, "the custom-source entry was never delivered in 8 tries"

    refused = events.put_events(Entries=[forged("aws.states", "forged")])
    assert refused["FailedEntryCount"] == 1, f"the aws.states entry was not refused: {refused!r}"
    entry = refused["Entries"][0]
    assert (entry.get("ErrorCode"), entry.get("ErrorMessage")) == (
        "NotAuthorizedForSourceException", "Not authorized for the source."), f"the aws.states entry result was {entry!r}"
    assert "EventId" not in entry, f"the refused entry carried an EventId: {entry!r}"

    # A real execution's status events take the same rule after the forged entry was sent. A
    # new rule can start matching AWS-sourced events later than custom ones, so an execution
    # whose events do not arrive is followed by a fresh one, at most three in all.
    genuine: list[dict] = []
    exec_arn = ""
    for attempt in range(3):
        started = time.monotonic()
        exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input="{}")["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=exec_arn: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        genuine = []
        while (not any(e["detail"].get("status") == "SUCCEEDED" for e in genuine)
               and time.monotonic() - started < 90):
            for env in _take(sqs, url):
                received.append(env)
                if env["source"] == "aws.states" and env["detail"].get("executionArn") == exec_arn:
                    genuine.append(env)
        if any(e["detail"].get("status") == "SUCCEEDED" for e in genuine):
            break
        assert attempt < 2, (
            f"no SUCCEEDED status event for any of 3 executions; last execution status "
            f"{sfn.describe_execution(executionArn=exec_arn)['status']!r}; received "
            f"{[(e['source'], e['detail'].get('status')) for e in received]!r}"
        )
    latency = time.monotonic() - started

    end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < end:
        received.extend(_take(sqs, url))
    leaked = [e for e in received if e["detail"].get("marker") == "forged"]
    assert leaked == [], f"the refused aws.states entry was delivered: {leaked!r}"
    succeeded = next(e for e in genuine if e["detail"]["status"] == "SUCCEEDED")
    assert succeeded["detail-type"] == _STATUS_DETAIL_TYPE and succeeded["resources"] == [exec_arn], (
        f"the genuine event has detail-type {succeeded['detail-type']!r} and "
        f"{len(succeeded['resources'])} resource(s), expected the execution ARN alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
