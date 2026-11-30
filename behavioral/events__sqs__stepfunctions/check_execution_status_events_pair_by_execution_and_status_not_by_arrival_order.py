"""execution-status-events-pair-by-execution-and-status-not-by-arrival-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-status-events-pair-by-execution-and-status-not-by-arrival-order"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

_STATUS_DETAIL_TYPE = "Step Functions Execution Status Change"
_READY_SOURCE = "sim2real.readiness"
_LABEL = {"Key": "sim2real", "Value": "sfn-status-order"}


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


def _make_queue(ctx, sqs, name: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _pull(sqs, url: str) -> list[dict]:
    """One receive of up to ten messages, each deleted and returned with its parsed body."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append({"MessageId": m["MessageId"], "Body": m["Body"]})
    return out


def _stop_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _role_for_states(ctx, iam, work_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-sfnq-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]

    def _drop(n=name):
        _teardown(lambda: iam.delete_role_policy(RoleName=n, PolicyName="send"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=n), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": work_arn}]}))
    return arn


def _machine(ctx, sfn, role_arn: str, work_url: str) -> str:
    definition = {
        "StartAt": "Send",
        "States": {"Send": {
            "Type": "Task",
            "Resource": "arn:aws:states:::sqs:sendMessage",
            "Parameters": {"QueueUrl": work_url, "MessageBody.$": "$.token"},
            "ResultSelector": {"MessageId.$": "$.MessageId"},
            "End": True,
        }},
    }
    name = ctx.unique_name("sim2real-xsvc-order-")[:80]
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


def _rule_to_queue(ctx, events, sqs, sm_arn: str, url: str, arn: str) -> str:
    rule = ctx.unique_name("sim2real-xsvc-sfnst-")[:64]
    # Matching on detail.stateMachineArn alone lets a custom readiness event prove the rule live.
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps({"detail": {"stateMachineArn": [sm_arn]}}),
        Tags=[_LABEL],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "status", "Arn": arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["status"]),
                             "ResourceNotFoundException"))
    return rule


def _await_rule_live(events, sqs, url: str, sm_arn: str, nonce: str) -> None:
    """Publish readiness events until one comes through the rule."""
    for attempt in range(8):
        sent = events.put_events(Entries=[{
            "Source": _READY_SOURCE, "DetailType": "readiness",
            "Detail": json.dumps({"stateMachineArn": sm_arn, "nonce": nonce, "n": attempt})}])
        assert sent["FailedEntryCount"] == 0, f"readiness PutEvents failed: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(json.loads(m["Body"]).get("source") == _READY_SOURCE for m in _pull(sqs, url)):
                return
    raise AssertionError("the rule never delivered a readiness event to its queue in 8 tries")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A standard execution emits one RUNNING and one SUCCEEDED status event that a consumer pairs
    by executionArn and status whatever order they arrive in; SUCCEEDED carries the Task's output.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    # The role comes first so its grant has the rest of the setup to propagate.
    work_name = ctx.unique_name("sim2real-xsvc-work-")[:80]
    role_arn = _role_for_states(
        ctx, iam, f"arn:aws:sqs:{ctx.region}:{ctx.account}:{work_name}")
    work_url, _ = _make_queue(ctx, sqs, work_name)
    status_url, status_arn = _make_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-status-")[:80])
    sm_arn = _machine(ctx, sfn, role_arn, work_url)
    _rule_to_queue(ctx, events, sqs, sm_arn, status_url, status_arn)

    nonce = ctx.unique_name("tok-")
    _await_rule_live(events, sqs, status_url, sm_arn, nonce)

    # fixed-wait: no API reports when the role's sqs:SendMessage grant is effective, and an
    # execution started before then fails inside the Task.
    time.sleep(20)
    # A new rule can start matching AWS-sourced events later than custom ones, so an execution
    # whose two events do not arrive is followed by a fresh one, at most three in all.
    tokens: list[str] = []
    by_status: dict[str, list[dict]] = {}
    for attempt in range(3):
        token = f"{nonce}-{attempt}"
        tokens.append(token)
        exec_input = json.dumps({"token": token})
        exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=exec_input)["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=exec_arn: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        # Keyed by status, so a SUCCEEDED event that lands before RUNNING counts all the same.
        by_status = {}
        deadline = time.monotonic() + 90
        while set(by_status) != {"RUNNING", "SUCCEEDED"} and time.monotonic() < deadline:
            for m in _pull(sqs, status_url):
                env = json.loads(m["Body"])
                if (env.get("source") == "aws.states"
                        and env["detail"].get("executionArn") == exec_arn):
                    by_status.setdefault(env["detail"]["status"], []).append(env)
        if set(by_status) == {"RUNNING", "SUCCEEDED"}:
            break
        assert attempt < 2 and "FAILED" not in by_status, (
            f"execution {attempt} produced status events {sorted(by_status)!r}, expected RUNNING "
            f"and SUCCEEDED; error/cause: "
            f"{[(e['detail'].get('error'), e['detail'].get('cause')) for v in by_status.values() for e in v]!r}"
        )

    described = sfn.describe_execution(executionArn=exec_arn)
    assert described["status"] == "SUCCEEDED", (
        f"DescribeExecution status {described['status']!r}, expected SUCCEEDED"
    )
    # The graded execution sends its token once; an earlier attempt may or may not have sent its own.
    work: dict[str, str] = {}
    work_deadline = time.monotonic() + 60
    while tokens[-1] not in work and time.monotonic() < work_deadline:
        work.update((m["Body"], m["MessageId"]) for m in _pull(sqs, work_url))
    assert tokens[-1] in work and set(work) <= set(tokens), (
        f"the work queue held {len(work)} distinct bodies, expected the graded execution's token "
        f"among only the {len(tokens)} sent"
    )

    running, succeeded = by_status["RUNNING"][0], by_status["SUCCEEDED"][0]
    for env in (running, succeeded):
        assert env["detail-type"] == _STATUS_DETAIL_TYPE, (
            f"detail-type {env['detail-type']!r}, expected {_STATUS_DETAIL_TYPE!r}"
        )
        assert env["resources"] == [exec_arn], (
            f"resources hold {len(env['resources'])} ARN(s), expected only the execution ARN"
        )
        assert env["detail"]["stateMachineArn"] == sm_arn, "the event names another state machine"
        assert env["detail"]["input"] == exec_input, (
            f"{env['detail']['status']} event input {env['detail']['input']!r}, "
            f"expected {exec_input!r}"
        )
    assert running["detail"]["startDate"] == succeeded["detail"]["startDate"], (
        f"startDate differs between RUNNING ({running['detail']['startDate']!r}) and SUCCEEDED "
        f"({succeeded['detail']['startDate']!r}) for one execution"
    )
    assert running["detail"]["stopDate"] is None and running["detail"]["output"] is None, (
        f"RUNNING carried stopDate {running['detail']['stopDate']!r} and output "
        f"{running['detail']['output']!r}, expected both null"
    )
    assert succeeded["detail"]["stopDate"] >= succeeded["detail"]["startDate"], (
        f"SUCCEEDED stopDate {succeeded['detail']['stopDate']!r} precedes startDate "
        f"{succeeded['detail']['startDate']!r}"
    )
    assert json.loads(succeeded["detail"]["output"]) == {"MessageId": work[token]}, (
        f"SUCCEEDED output {succeeded['detail']['output']!r} does not name the MessageId the "
        f"work queue delivered"
    )
    assert json.loads(described["output"]) == json.loads(succeeded["detail"]["output"]), (
        f"DescribeExecution output {described['output']!r} differs from the SUCCEEDED event's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
