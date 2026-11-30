"""execution-status-change-reaches-a-default-bus-rule-but-not-a-custom-bus-twin."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-status-change-reaches-a-default-bus-rule-but-not-a-custom-bus-twin"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

STATES_SOURCE = "aws.states"
STATUS_DETAIL_TYPE = "Step Functions Execution Status Change"
PROBE_SOURCE = "sim2real.bus-twin-probe"
WARM_SOURCE = PROBE_SOURCE
WAIT_S = 180.0

MACHINE = {
    "StartAt": "Emit",
    "States": {"Emit": {"Type": "Pass", "Result": {"stage": "emitted"}, "End": True}},
}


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


def _latency(observe, *, budget_s: float = WAIT_S, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control path delivered nothing within {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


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
    role = ctx.unique_name("sim2real-xsvc-twin-role-")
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
    name = ctx.unique_name("sim2real-xsvc-twin-sm-")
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
    """Resend a custom-source event until the rule delivers one: a new rule matches only once it has
    propagated, and an execution's status events emitted before then are never redelivered."""
    where = {"EventBusName": bus} if bus else {}
    for attempt in range(8):
        put = events.put_events(Entries=[{
            "Source": WARM_SOURCE, "DetailType": "rule warm-up",
            "Detail": json.dumps({"stateMachineArn": sm_arn, "status": "SUCCEEDED", "warm": attempt}), **where,
        }])
        assert put["FailedEntryCount"] == 0, f"the warm-up entry was refused: {put['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(e.get("source") == WARM_SOURCE for e in _take(sqs, url)):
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
    "axis:negative-delivery",
    "cap:c7",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Step Functions publishes its execution status changes, with source aws.states, to the default
    bus only: a custom-bus rule with the same pattern receives nothing, though that bus still routes
    a PutEvents entry naming the same state machine to the same queue."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    sm_arn = _machine(ctx, iam, sfn)
    home_url, home_arn = _queue(ctx, sqs, "home")
    twin_url, twin_arn = _queue(ctx, sqs, "twin")

    bus = ctx.unique_name("sim2real-xsvc-twin-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    home_rule = _route(
        ctx, events, ctx.unique_name("sim2real-xsvc-home-"),
        {"source": [STATES_SOURCE, WARM_SOURCE], "detail": {"stateMachineArn": [sm_arn]}},
        home_arn,
    )
    _admit(sqs, home_url, home_arn, home_rule)
    twin_rule = _route(
        ctx, events, ctx.unique_name("sim2real-xsvc-twin-"),
        {"source": [STATES_SOURCE, PROBE_SOURCE], "detail": {"stateMachineArn": [sm_arn]}},
        twin_arn, bus=bus,
    )
    _admit(sqs, twin_url, twin_arn, twin_rule)
    _warm(events, sqs, home_url, sm_arn)
    _warm(events, sqs, twin_url, sm_arn, bus=bus)

    token = ctx.unique_name("t")
    names: dict[str, str] = {}

    def _start() -> None:
        name = ctx.unique_name("t")
        arn = sfn.start_execution(
            stateMachineArn=sm_arn, name=name, input=json.dumps({"token": name})
        )["executionArn"]
        names[arn] = name

    home_seen: list[dict] = []

    def _home_complete() -> str | None:
        home_seen.extend(_take(sqs, home_url))
        for arn in names:
            statuses = {e["detail"].get("status") for e in home_seen
                        if e.get("detail", {}).get("executionArn") == arn}
            if {"RUNNING", "SUCCEEDED"} <= statuses:
                return arn
        return None

    latency, exec_arn = _deliver(_start, _home_complete)
    stray = [e for e in _absent_for(lambda: _take(sqs, twin_url), latency)
             if e.get("source") != PROBE_SOURCE]
    assert stray == [], (
        f"the custom-bus rule received {len(stray)} event(s) although Step Functions publishes "
        f"only to the default bus: {stray!r}"
    )

    described = sfn.describe_execution(executionArn=exec_arn)
    assert described["status"] == "SUCCEEDED", f"execution status is {described['status']!r}"
    own = [e for e in home_seen if e.get("detail", {}).get("executionArn") == exec_arn]
    assert {e["source"] for e in own} == {STATES_SOURCE}, (
        f"every default-bus event should carry source {STATES_SOURCE!r}, got "
        f"{sorted({e['source'] for e in own})!r}"
    )
    assert {e["detail-type"] for e in own} == {STATUS_DETAIL_TYPE}, (
        f"unexpected detail-type values {sorted({e['detail-type'] for e in own})!r}"
    )
    assert all(e["resources"] == [exec_arn] for e in own), (
        f"each event's resources should be exactly the execution ARN, got {[e['resources'] for e in own]!r}"
    )
    assert all(e["detail"]["stateMachineArn"] == sm_arn and e["detail"]["name"] == names[exec_arn] for e in own), (
        f"event details disagree with the started execution: {[e['detail'] for e in own]!r}"
    )

    put = events.put_events(Entries=[{
        "EventBusName": bus, "Source": PROBE_SOURCE, "DetailType": "bus twin probe",
        "Detail": json.dumps({"stateMachineArn": sm_arn, "token": token}),
    }])
    assert put["FailedEntryCount"] == 0, f"PutEvents to the custom bus failed: {put['Entries']!r}"

    probe_seen: list[dict] = []

    def _probe_arrived() -> bool:
        probe_seen.extend(_take(sqs, twin_url))
        return any(e.get("detail", {}).get("token") == token for e in probe_seen)

    _latency(_probe_arrived)
    assert {e.get("source") for e in probe_seen} == {PROBE_SOURCE}, (
        f"the custom-bus queue should hold only PutEvents entries, got sources "
        f"{[e.get('source') for e in probe_seen]!r}"
    )
    tokened = [e for e in probe_seen if e.get("detail", {}).get("token") == token]
    assert {e["id"] for e in tokened} == {put["Entries"][0]["EventId"]}, (
        f"delivered event ids {[e['id'] for e in tokened]!r} differ from the id PutEvents "
        f"returned {put['Entries'][0]['EventId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
