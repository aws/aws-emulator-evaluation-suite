"""events-pattern-prefix-on-resources-delivers-only-an-element-starting-with-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-pattern-prefix-on-resources-delivers-only-an-element-starting-with-it"
GROUP = "event-propagation"
SERVICES = ["events", "sqs"]

_KIND = "sim2real.resources-prefix"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[dict]:
    """Every envelope one long poll returns, deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)],
        )
    return [json.loads(m["Body"]) for m in msgs]


_DEPTH = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)


def _depth(sqs, url: str) -> dict[str, int]:
    """The queue's own count of messages still waiting, in flight or delayed."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    return {name: int(attrs[name]) for name in _DEPTH}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A prefix matcher on the resources array delivers an event when any one element starts with
    the operand, exactly or longer, and withholds one whose elements only contain it further in,
    differ in case or are absent; TestEventPattern gives the same verdicts."""
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-rpfx-")
    bus_arn = events.create_event_bus(Name=bus, Tags=labels)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    queue = ctx.unique_name("sim2real-xsvc-rpfx-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    source = f"sim2real.{ctx.unique_name('emit-')}"
    operand = f"{queue_arn}/"
    pattern = {"source": [source], "detail-type": [_KIND], "resources": [{"prefix": operand}]}
    rule = ctx.unique_name("sim2real-xsvc-rpfx-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern), Tags=labels
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
            "ResourceNotFoundException",
        )
    )
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"

    # Each case lists the resources it is sent with; None sends the event with no resources.
    cases = {
        "later-element": [bus_arn, f"{operand}orders"],
        "exact-operand": [operand],
        "contained-further-in": [f"{bus_arn}/{operand}"],
        "upper-case": [operand.upper() + "orders"],
        "operand-minus-slash": [queue_arn],
        "no-resources": None,
    }
    matching = {"later-element", "exact-operand"}

    for case, resources in cases.items():
        probe = {
            "version": "0", "id": "6a7e1c2b-1111-4222-8333-444455556666", "detail-type": _KIND,
            "source": source, "account": ctx.account, "time": "2026-01-01T00:00:00Z",
            "region": ctx.region, "resources": resources or [], "detail": {"case": case},
        }
        verdict = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(probe))
        assert verdict["Result"] is (case in matching), (
            f"TestEventPattern said {verdict['Result']!r} for case {case!r} with resources "
            f"{resources!r}; expected {case in matching!r}"
        )

    entries = []
    for case, resources in cases.items():
        entry = {"Source": source, "DetailType": _KIND, "EventBusName": bus,
                 "Detail": json.dumps({"case": case})}
        if resources is not None:
            entry["Resources"] = resources
        entries.append(entry)
    sent = events.put_events(Entries=entries)
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    arrived: dict[str, dict] = {}
    started = time.monotonic()
    budget = min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while not matching <= set(arrived):
        for env in _take(sqs, url):
            arrived.setdefault(env["detail"]["case"], env)
        if time.monotonic() - started > budget:
            raise AssertionError(
                f"after {budget:.0f}s only {sorted(arrived)!r} of the matching cases "
                f"{sorted(matching)!r} reached the queue"
            )
    latency = time.monotonic() - started

    # The matching cases rode the same PutEvents call, so their arrival bounds the others' trip.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        for env in _take(sqs, url):
            arrived.setdefault(env["detail"]["case"], env)
    # The queue itself must hold nothing either: every delivery was received and deleted above.
    depth = _depth(sqs, url)
    assert depth == dict.fromkeys(_DEPTH, 0), (
        f"after the hold the queue still counts {depth!r}; every delivered event was already "
        f"received and deleted"
    )
    assert set(arrived) == matching, (
        f"delivered cases {sorted(arrived)!r}; only {sorted(matching)!r} have an element "
        f"starting with the operand"
    )

    for case in sorted(matching):
        env = arrived[case]
        assert sorted(env["resources"]) == sorted(cases[case]), (
            f"case {case!r} arrived with resources {env['resources']!r}, sent {cases[case]!r}"
        )
        assert (env["source"], env["detail-type"]) == (source, _KIND), (
            f"case {case!r} arrived with source/detail-type "
            f"{(env['source'], env['detail-type'])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
