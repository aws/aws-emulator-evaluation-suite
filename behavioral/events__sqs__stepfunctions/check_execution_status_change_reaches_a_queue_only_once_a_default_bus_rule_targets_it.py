"""execution-status-change-reaches-a-queue-only-once-a-default-bus-rule-targets-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-status-change-reaches-a-queue-only-once-a-default-bus-rule-targets-it"
GROUP = "eventing"
SERVICES = ["events", "sqs", "stepfunctions"]

STATES_SOURCE = "aws.states"
WAIT_S = 180.0
WARM_SOURCE = "sim2real.late-rule-warm"

MACHINE = {
    "StartAt": "Emit",
    "States": {"Emit": {"Type": "Pass", "Result": {"stage": "routed"}, "End": True}},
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
    role = ctx.unique_name("sim2real-xsvc-late-role-")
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
    name = ctx.unique_name("sim2real-xsvc-late-sm-")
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
    """The default bus delivers a Step Functions status change to a queue only through a rule: a queue
    whose policy already admits a rule that does not exist yet stays empty while a twin rule's queue
    receives the event, and once that rule is created the next execution reaches it."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    sm_arn = _machine(ctx, iam, sfn)
    pattern = {"source": [STATES_SOURCE, WARM_SOURCE],
               "detail": {"stateMachineArn": [sm_arn], "status": ["SUCCEEDED"]}}
    ctl_url, ctl_arn = _queue(ctx, sqs, "ctl")
    late_url, late_arn = _queue(ctx, sqs, "late")
    ctl_rule = _route(ctx, events, ctx.unique_name("sim2real-xsvc-ctl-"), pattern, ctl_arn)
    _admit(sqs, ctl_url, ctl_arn, ctl_rule)
    _warm(events, sqs, ctl_url, sm_arn)
    late_name = ctx.unique_name("sim2real-xsvc-late-")
    # The late rule's ARN differs from the control rule's only in its name.
    late_rule = ctl_rule.rsplit("/", 1)[0] + "/" + late_name
    _admit(sqs, late_url, late_arn, late_rule)

    def _run_and_await_control() -> tuple[float, list[str]]:
        mine: list[str] = []
        got: list[dict] = []

        def _start() -> None:
            mine.append(sfn.start_execution(
                stateMachineArn=sm_arn, name=ctx.unique_name("r"), input="{}"
            )["executionArn"])

        def _control_has_it() -> str | None:
            got.extend(e for e in _take(sqs, ctl_url) if e.get("source") == STATES_SOURCE)
            return next((e["detail"]["executionArn"] for e in got
                         if e["detail"].get("executionArn") in mine), None)

        latency, _ = _deliver(_start, _control_has_it)
        return latency, mine

    latency, before = _run_and_await_control()
    early = _absent_for(lambda: _take(sqs, late_url), latency)
    assert early == [], (
        f"with no rule targeting it, the queue received {len(early)} event(s): {early!r}"
    )
    depth = sqs.get_queue_attributes(
        QueueUrl=late_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the untargeted queue's counters should be zero, got {depth!r}"
    )

    created = _route(ctx, events, late_name, pattern, late_arn)
    assert created == late_rule, f"the new rule's ARN {created!r} should be {late_rule!r}"
    _warm(events, sqs, late_url, sm_arn)

    after: list[str] = []
    late_seen: list[dict] = []
    for _ in range(3):
        _, mine = _run_and_await_control()
        after.extend(mine)
        late_seen.extend(e for e in _absent_for(lambda: _take(sqs, late_url), 0.0, floor_s=8.0)
                         if e.get("source") == STATES_SOURCE)
        if late_seen:
            break
    assert late_seen, f"the queue received nothing after its rule was created ({len(after)} executions)"
    runs = {e["detail"]["executionArn"] for e in late_seen}
    assert not runs & set(before), (
        "an execution that finished before the rule existed must never reach the queue"
    )
    assert runs <= set(after), (
        f"the queue received events for executions it never ran after the rule existed: {sorted(runs)!r}"
    )
    assert {(e["source"], e["detail"]["status"]) for e in late_seen} == {(STATES_SOURCE, "SUCCEEDED")}, (
        f"the late rule admits only SUCCEEDED aws.states events, got "
        f"{sorted({(e['source'], e['detail']['status']) for e in late_seen})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
