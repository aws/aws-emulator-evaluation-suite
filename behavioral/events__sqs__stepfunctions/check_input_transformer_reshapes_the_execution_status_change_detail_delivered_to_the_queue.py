"""input-transformer-reshapes-the-execution-status-change-detail-delivered-to-the-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-transformer-reshapes-the-execution-status-change-detail-delivered-to-the-queue"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

STATES_SOURCE = "aws.states"
WAIT_S = 180.0
WARM_SOURCE = "sim2real.shape-warm"

MACHINE = {
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "Parameters": {"echo.$": "$.token", "stage": "shaped"},
                        "End": True}},
}

PATHS = {
    "execution": "$.detail.executionArn",
    "machine": "$.detail.stateMachineArn",
    "status": "$.detail.status",
    "run": "$.detail.name",
    "result": "$.detail.output",
    "origin": "$.source",
}
TEMPLATE = (
    '{"execution": <execution>, "machine": <machine>, "status": <status>, "run": <run>, '
    '"origin": <origin>, "result": <result>}'
)

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[dict]:
    """One short receive; every body is parsed, and the messages are deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)],
        )
    return [json.loads(m["Body"]) for m in msgs]


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _admit(sqs, url: str, queue_arn: str, rule_arn: str) -> None:
    """Let exactly one rule send to the queue."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _route(ctx, events, name: str, pattern: dict, queue_arn: str, bus: str | None = None) -> str:
    """A rule (on ``bus``, else the default bus) whose one target is the queue; returns its ARN."""
    where = {"EventBusName": bus} if bus else {}
    arn = events.put_rule(
        Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}], **where,
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, **where), "ResourceNotFoundException"))
    events.put_targets(Rule=name, Targets=[{"Id": "sink", "Arn": queue_arn}], **where)
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=name, Ids=["sink"], **where), "ResourceNotFoundException")
    )
    return arn


def _machine(ctx, iam, sfn) -> str:
    """A Standard state machine of one Pass state, run by a role this check owns."""
    role = ctx.unique_name("sim2real-xsvc-shape-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-shape-sm-")
    for attempt in range(8):
        try:
            sm_arn = sfn.create_state_machine(
                name=name, definition=json.dumps(MACHINE), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))

    def _drop() -> None:
        sfn.delete_state_machine(stateMachineArn=sm_arn)
        # DELETING can last minutes; the role is removed only once the machine is gone.
        for _ in range(22):
            try:
                sfn.describe_state_machine(stateMachineArn=sm_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    return
                raise
            time.sleep(10)
        raise AssertionError(f"state machine {name!r} still present 220s after its delete")

    ctx.on_cleanup(_drop)
    return sm_arn


def _warm(events, sqs, url: str, sm_arn: str, bus: str | None = None) -> None:
    """Resend a custom-source event until the rule delivers it reshaped: a new rule matches only once it has
    propagated, and an execution's status events emitted before then are never redelivered."""
    where = {"EventBusName": bus} if bus else {}
    for attempt in range(8):
        put = events.put_events(Entries=[{
            "Source": WARM_SOURCE, "DetailType": "rule warm-up",
            "Detail": json.dumps({"stateMachineArn": sm_arn, "status": "SUCCEEDED", "executionArn": "warm",
                                 "name": f"warm-{attempt}", "output": "{}"}), **where,
        }])
        assert put["FailedEntryCount"] == 0, f"the warm-up entry was refused: {put['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(e.get("origin") == WARM_SOURCE for e in _take(sqs, url)):
                return
    raise AssertionError("the rule delivered none of 8 warm-up events")


def _deliver(start, done, *, attempts: int = 3, wait_s: float = 60.0):
    """Start executions until ``done()`` names one whose events arrived; ``(seconds, that one)``.
    A status-change event is not promised for every execution, so a few executions are allowed."""
    for _ in range(attempts):
        start()
        began = time.monotonic()
        while time.monotonic() - began < wait_s:
            got = done()
            if got:
                return time.monotonic() - began, got
            time.sleep(1)
    raise AssertionError(f"no execution's events arrived across {attempts} executions of {wait_s}s each")


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An input transformer on a default-bus rule reads the execution-specific detail fields of a Step
    Functions status-change event, and the queue receives exactly the template filled with them."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    sm_arn = _machine(ctx, iam, sfn)
    url, queue_arn = _queue(ctx, sqs, "shape")
    rule = ctx.unique_name("sim2real-xsvc-shape-")
    rule_arn = events.put_rule(
        Name=rule, State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
        EventPattern=json.dumps({"source": [STATES_SOURCE, WARM_SOURCE],
                                 "detail": {"stateMachineArn": [sm_arn], "status": ["SUCCEEDED"]}}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    _admit(sqs, url, queue_arn, rule_arn)
    events.put_targets(Rule=rule, Targets=[{
        "Id": "shaped", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": PATHS, "InputTemplate": TEMPLATE},
    }])
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["shaped"]), "ResourceNotFoundException")
    )
    _warm(events, sqs, url, sm_arn)

    names: dict[str, str] = {}

    def _start() -> None:
        name = ctx.unique_name("s")
        arn = sfn.start_execution(
            stateMachineArn=sm_arn, name=name, input=json.dumps({"token": name})
        )["executionArn"]
        names[arn] = name

    seen: list[dict] = []

    def _arrived() -> str | None:
        seen.extend(e for e in _take(sqs, url) if e.get("origin") == STATES_SOURCE)
        return next((b.get("execution") for b in seen if b.get("execution") in names), None)

    _, exec_arn = _deliver(_start, _arrived)
    token = names[exec_arn]
    described = sfn.describe_execution(executionArn=exec_arn)
    assert described["status"] == "SUCCEEDED", f"execution status is {described['status']!r}"
    body = next(b for b in seen if b.get("execution") == exec_arn)
    assert set(body) == set(PATHS), (
        f"the delivered body should hold only the template's keys {sorted(PATHS)!r}, got {sorted(body)!r}"
    )
    assert (body["execution"], body["machine"], body["run"]) == (exec_arn, sm_arn, token), (
        f"the template should carry the execution ARN, machine ARN and name of the run started, got "
        f"{(body['execution'], body['machine'], body['run'])!r}"
    )
    assert (body["status"], body["origin"]) == ("SUCCEEDED", STATES_SOURCE), (
        f"expected status SUCCEEDED from source {STATES_SOURCE!r}, got "
        f"{(body['status'], body['origin'])!r}"
    )
    assert isinstance(body["result"], str), (
        f"detail.output is a JSON string, so the template should carry a string, got {body['result']!r}"
    )
    assert json.loads(body["result"]) == {"echo": token, "stage": "shaped"}, (
        f"the carried output should be the Pass state's result built from the run's input, got "
        f"{body['result']!r}"
    )
    assert json.loads(body["result"]) == json.loads(described["output"]), (
        f"the carried output {body['result']!r} disagrees with DescribeExecution {described['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
